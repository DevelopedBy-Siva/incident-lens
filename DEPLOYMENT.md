# Production Deployment

This document describes the current production deployment of IncidentLens. AWS resources were configured manually in the AWS console; GitHub Actions builds and publishes container images but does not create or update AWS services.

## Architecture

```text
Browser
  | HTTPS
  v
Vercel React app
  | /api/* rewrite (current upstream is the ALB over HTTP)
  v
Application Load Balancer :80
  | target group :8000
  v
ECS Fargate API service -----> Supabase PostgreSQL
  |
  | SendMessage
  v
SQS investigation queue ---> Lambda worker -----> Supabase PostgreSQL
          |
          +-- redrive after repeated failures --> SQS DLQ
```

The API and worker share the IncidentLens PostgreSQL database. The production Supabase project is managed separately from AWS. ShopEasy's demo database and local Compose services are separate from this deployment.

## AWS resources

The current deployment is in `us-east-2` and uses these resources:

| Resource | Name / setting |
| --- | --- |
| ECS cluster | `incident-lens` |
| ECS API service and task definition family | `incident-lens-api` |
| ECR API repository | `incident-lens-api` |
| ECR worker repository | `incident-lens-worker` |
| API container port | `8000` |
| ALB target group | `incident-lens-api-tg` |
| API health check | `GET /ready` |
| SQS main queue | `incident-lens-investigations` |
| SQS dead-letter queue | `incident-lens-investigations-dlq` |
| Lambda worker | `incident-lens-investigation-worker` |
| CloudWatch API log group | `/ecs/incident-lens-api` |
| Secrets Manager secret | `incident-lens/prod` |

Use the resource ARNs and queue URLs from the AWS account when configuring roles and task definitions. Do not commit secret values, account credentials, or environment-specific ARNs to this repository.

### Roles and network

- The ECS task execution role pulls images from ECR, writes container logs, and reads the `incident-lens/prod` secret.
- The ECS API task role allows the API to call `sqs:SendMessage` on the main investigation queue. The application uses the AWS SDK credential chain; do not put AWS access keys in the API container.
- The Lambda execution role can poll the SQS source queue, write Lambda logs, and access the VPC as configured. Its database network path must reach the Supabase endpoint.
- The ALB security group accepts public HTTP on port 80. The ECS task security group accepts port 8000 only from the ALB security group. The tasks need outbound connectivity to Supabase and AWS APIs.

## API configuration

Configure these values on the ECS API task definition, then deploy the task revision through the ECS service:

| Name | Source / value |
| --- | --- |
| `APP_ENV` | `production` |
| `AWS_REGION` | `us-east-2` |
| `SQS_QUEUE_URL` | URL of `incident-lens-investigations` |
| `SQS_DLQ_URL` | URL of `incident-lens-investigations-dlq` (reported in API queue status) |
| `CORS_ORIGINS` | Exact frontend origin, for example `https://incident-lens-delta.vercel.app` |
| `DATABASE_URL` | `DATABASE_URL` JSON key from the `incident-lens/prod` Secrets Manager secret |
| `SECRET_KEY` | `SECRET_KEY` JSON key from that same secret |

Map `DATABASE_URL` and `SECRET_KEY` as ECS **Secrets**, not plain environment values. Keep credentials out of task-definition text fields, source control, and logs. The ALB listener forwards to the ECS target group on port 8000; the readiness check path is `/ready`.

## Investigation queue flow

1. The authenticated dashboard calls `POST /api/incidents/{incident_id}/investigate`. The default workflow is `agentic`; the request can select `deterministic` or `single_call_llm` as well.
2. The API creates a queued investigation record in PostgreSQL, sends a small JSON message to SQS, and returns `202 Accepted` with the investigation details. The SQS message contains the investigation, incident, and project IDs, workflow, trigger source, and enqueue timestamp. It does not contain credentials or the full incident payload.
3. The Lambda event source mapping delivers messages from the main queue to `app.serving.lambda_handler.handler`.
4. Lambda loads the record and project configuration from PostgreSQL, runs the requested workflow, and writes progress and results back to PostgreSQL. The browser reads that state through the API.
5. Failed records are reported with `batchItemFailures`, so SQS retries only the failed messages. After the queue's configured receive limit, SQS redrives the message to the DLQ.

### SQS and Lambda settings

- Keep the main queue's redrive policy pointed at `incident-lens-investigations-dlq`. The current setup uses a maximum receive count of 5.
- The current main queue visibility timeout is 1800 seconds. Keep it at least six times the Lambda timeout; the current Lambda timeout is 300 seconds.
- Configure the main-queue event source mapping with the worker function, a small batch size (1 is easiest to troubleshoot), and **ReportBatchItemFailures** enabled. The handler relies on that response type to retry individual failures.
- The worker image is built for `linux/amd64`; configure the Lambda function architecture as `x86_64`.
- Set `DATABASE_URL` for the Lambda worker. The SQS event source mapping supplies queue messages, so the worker does not need `SQS_QUEUE_URL` or `SQS_DLQ_URL`.
- The application code reads the Lambda database URL from its environment. Store it in Lambda's encrypted configuration or use a managed secret retrieval pattern; do not put it in source control or share it in logs.
- The DLQ is for failed messages and operational inspection. A separate DLQ consumer is not part of the current deployment; do not assume a message in the DLQ has automatically updated the UI's investigation status.

## Image build and release

The workflow is [`.github/workflows/log-analyzer-ci.yml`](.github/workflows/log-analyzer-ci.yml).

1. A push or pull request that changes `log-analyzer/**` or the workflow runs the `build-and-test` job. It installs Python dependencies, checks imports and syntax, runs backend tests, builds the API image, and checks its contents.
2. A push to branch `v2` runs `publish-images` after `build-and-test` succeeds. Pull requests do not publish images.
3. The workflow pushes both `incident-lens-api` and `incident-lens-worker` to ECR, tagged with the commit SHA and `latest`. The worker image is built as a single `linux/amd64` image without provenance metadata so Lambda accepts its manifest.
4. GitHub Actions does **not** update the ECS task definition/service or the Lambda function. After an image publish, update the API task definition's image to the desired SHA tag and deploy the ECS service. Update the Lambda function to the desired worker SHA image URI as a separate step. Prefer a commit SHA tag to `latest` when selecting a release so the deployed image is identifiable.

The workflow expects GitHub repository secret values `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, plus the repository variable `AWS_REGION=us-east-2`. The IAM principal behind those credentials should be limited to the required ECR repositories and actions. Never add the values themselves to this document.

## Frontend on Vercel

The Vercel project serves `log-analyzer-frontend` and should use that folder as its **Root Directory**. Its [`vercel.json`](log-analyzer-frontend/vercel.json) sends `/api/:path*` to the ALB before the catch-all rewrite serves the React app. This lets the browser request the API through the Vercel HTTPS origin.

Set the Vercel production environment variable `REACT_APP_API_URL` to the frontend origin, without an `/api` suffix, for example:

```text
https://incident-lens-delta.vercel.app
```

The frontend is a client-side React build, so this URL is public and is compiled into the browser bundle. It is not a secret. Redeploy the frontend after changing the variable or `vercel.json`. Keep the ECS `CORS_ORIGINS` value aligned with the actual Vercel origin.

**TLS limitation:** the current Vercel rewrite forwards to the ALB's HTTP listener. HTTPS protects the browser-to-Vercel hop, but not the Vercel-to-ALB hop. For production use with credentials or other sensitive requests, put HTTPS on the ALB using a custom API hostname and an ACM certificate, then change the rewrite destination to that HTTPS hostname.

## Deployment checks and troubleshooting

- Open `https://<frontend-origin>/api/auth/me`. A JSON authentication response (normally `401` when no session is sent) confirms the Vercel API rewrite reached FastAPI. Seeing the React app means the rewrite was not loaded; check the Vercel Root Directory and redeploy.
- Check `GET /ready` through the ALB target group and confirm ECS targets are healthy.
- In ECS CloudWatch logs, `POST /api/incidents/<id>/investigate` should return `202 Accepted`, followed by an `[SQS_ENQUEUED]` log with an SQS message ID.
- Check the main SQS queue's visible and in-flight message counts, then check Lambda logs for `[LAMBDA_WORKER] Processing investigation_id=...` and completion/error messages.
- If messages reach the DLQ, inspect the Lambda error and message receive count. Fix the cause before redriving messages; repeated failures can otherwise send them back to the DLQ.
- If the browser reports mixed content, make sure `REACT_APP_API_URL` uses the Vercel HTTPS origin and the deployed Vercel rewrite is active. Do not set it directly to the ALB's `http://` URL.


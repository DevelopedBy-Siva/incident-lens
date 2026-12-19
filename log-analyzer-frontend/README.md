# IncidentLens workbench

The React application provides the incident list, investigation reports, evidence browser, activity timeline, integration settings, and project settings. The backend owns investigation and authorization logic.

From this directory, install dependencies and start the development server:

```sh
npm ci
npm start
```

The API URL defaults to `http://localhost:8000`. Set `REACT_APP_API_URL` in a frontend-local `.env` file when using another backend. Run `npm test -- --watchAll=false` for the component tests and `npm run build` for the production build.

For the full stack setup, demo workflow, and evaluation instructions, see the [root README](../README.md).

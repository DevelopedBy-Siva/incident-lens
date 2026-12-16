import os

from opentelemetry import metrics, trace
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor


def configure(service: str) -> None:
    from opentelemetry.instrumentation.sqlalchemy import SQLAlchemyInstrumentor
    from shopeasy.common import engine

    # Honor the standard SDK opt-out for isolated tests and local tools that
    # have no OTLP collector. Application containers keep the default exporter.
    if os.getenv("OTEL_SDK_DISABLED", "").lower() == "true" or os.getenv("OTEL_TRACES_EXPORTER", "otlp").lower() == "none":
        SQLAlchemyInstrumentor().instrument(engine=engine)
        return

    resource = Resource.create({"service.name": service, "service.version": os.getenv("APP_VERSION", "1.0.0"), "deployment.environment": os.getenv("ENVIRONMENT", "demo")})
    provider = TracerProvider(resource=resource)
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://alloy:4317"), insecure=True)))
    trace.set_tracer_provider(provider)
    SQLAlchemyInstrumentor().instrument(engine=engine)

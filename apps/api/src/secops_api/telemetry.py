import json
import logging
from contextvars import ContextVar

from fastapi import FastAPI
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from .settings import get_settings

log = logging.getLogger("secops.request")
tenant_ctx: ContextVar[str | None] = ContextVar("tenant_id", default=None)


class JsonFormatter(logging.Formatter):
    def format(self, r: logging.LogRecord) -> str:
        ctx = trace.get_current_span().get_span_context()
        return json.dumps(
            {
                "ts": self.formatTime(r),
                "level": r.levelname,
                "msg": r.getMessage(),
                "logger": r.name,
                "tenant_id": tenant_ctx.get(),
                "trace_id": f"{ctx.trace_id:032x}" if ctx.is_valid else None,
            }
        )


def setup_logging() -> None:
    h = logging.StreamHandler()
    h.setFormatter(JsonFormatter())
    logging.basicConfig(level=logging.INFO, handlers=[h], force=True)


def setup_tracing(app: FastAPI) -> None:
    provider = TracerProvider(resource=Resource.create({"service.name": "secops-api"}))
    if get_settings().otlp_endpoint:
        provider.add_span_processor(
            BatchSpanProcessor(
                OTLPSpanExporter(endpoint=f"{get_settings().otlp_endpoint}/v1/traces")
            )
        )
    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider)


def tag_tenant(tenant_id: str) -> None:
    """Put tenant_id on the log context and the current span."""
    from .quota import limiter

    limiter.check(tenant_id)
    tenant_ctx.set(tenant_id)
    trace.get_current_span().set_attribute("tenant_id", tenant_id)
    log.info("request authenticated")

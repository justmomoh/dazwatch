"""OpenTelemetry tracing: one trace per ticket, from the prompt to the last tool result.

The MCP SDK already makes a span for every message and carries the trace from the agent to the
tool servers. This module sends those spans to the lab's collector and adds the parts only we
know: the prompt and reply, the token used, and the caller's verified identity.

With DAZWATCH_OTLP_URL empty nothing is exported and the lab works as before.
"""
import json
import logging

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

MAX_TEXT = 1500            # keeps one span well inside Splunk's field-extraction limit
tracer = trace.get_tracer("dazwatch")


def start(service, cfg):
    """Send this process's spans to the collector. Returns the provider, or None if tracing is off."""
    if not cfg.otlp_url:
        return None
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    # a collector that's down must not bury the agent's output or slow it down
    for name in ("opentelemetry.exporter", "opentelemetry.sdk", "urllib3"):
        logging.getLogger(name).setLevel(logging.CRITICAL)
    # com.splunk.source becomes the event's `source` in Splunk
    provider = TracerProvider(resource=Resource.create({"service.name": service, "com.splunk.source": service}))
    provider.add_span_processor(BatchSpanProcessor(
        OTLPSpanExporter(endpoint=cfg.otlp_url.rstrip("/") + "/v1/traces", timeout=5), schedule_delay_millis=1000))
    trace.set_tracer_provider(provider)
    return provider


def text(v):
    v = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, default=str)
    return v if len(v) <= MAX_TEXT else v[:MAX_TEXT] + f"...[{len(v) - MAX_TEXT} more chars]"


def current_ids():
    """The ids that tie a log line to its trace."""
    c = trace.get_current_span().get_span_context()
    if not c.is_valid:
        return {}
    return {"trace_id": trace.format_trace_id(c.trace_id), "span_id": trace.format_span_id(c.span_id)}

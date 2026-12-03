"""Tracing without plaintext (CLAUDE.md rule 10, ADR 0007).

Every span passes AllowlistExporter on its way out. It keeps approved attribute keys,
approved events with approved attributes, approved resource attributes and the status
code; everything else is dropped, whatever the instrumentation or its environment
variables put in. Span names are kept only when they are the method and the route
template the instrumentation derived them from.

The global tracer provider is never set: the provider goes to the instrumentation
explicitly. The global propagator is an empty one, so an inbound traceparent, tracestate
or baggage header is never adopted.
"""

from __future__ import annotations

import os
import secrets
import sys
from collections.abc import Mapping, Sequence
from types import MappingProxyType

from fastapi import FastAPI
from opentelemetry import propagate, trace
from opentelemetry.context import Context
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.metrics import NoOpMeterProvider
from opentelemetry.propagators.textmap import (
    CarrierT,
    Getter,
    Setter,
    TextMapPropagator,
    default_getter,
    default_setter,
)
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import Event, ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (
    ConsoleSpanExporter,
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)
from opentelemetry.sdk.trace.id_generator import IdGenerator
from opentelemetry.trace import SpanContext, Status

from app.config import branding
from app.config.settings import LOOPBACK, Settings, env_name

# The variable that switches plaintext spans on, as the messages name it.
PLAINTEXT = env_name("trace_plaintext")

# The instrumentation's default (pre-stable) HTTP conventions. Left out on purpose:
# http.target and http.url (path and query), http.host and http.server_name (the Host
# header), http.user_agent, net.peer.* (the client), and captured headers.
HTTP_KEYS = frozenset(
    {"http.method", "http.route", "http.status_code", "http.scheme", "http.flavor"}
)
# The agent loop's attributes (M1 PR 10, ADR 0007), approved by name. Each value is an
# id, a hash, a count (capped by the loop), a registered tool name or an error type:
# never text from a prompt, a document, an answer or a tool argument (CLAUDE.md rule 10).
# The loop sets them on the request's span (app/harness/loop.py).
LOOP: Mapping[str, str] = MappingProxyType(
    {
        "prompt_version": f"{branding.SLUG}.prompt.version",
        "prompt_sha256": f"{branding.SLUG}.prompt.sha256",
        "model": "gen_ai.request.model",
        "input_tokens": "gen_ai.usage.input_tokens",
        "output_tokens": "gen_ai.usage.output_tokens",
        "stop": f"{branding.SLUG}.loop.stop",
        "turns": f"{branding.SLUG}.loop.turns",
        "tools": f"{branding.SLUG}.loop.tools",
        "tool_errors": f"{branding.SLUG}.loop.tool_errors",
        "error": f"{branding.SLUG}.loop.error",
        "error_cause": f"{branding.SLUG}.loop.error_cause",
        # The ids of the proposals a request stored (M1 PR 14): random, approving nothing.
        "proposals": f"{branding.SLUG}.loop.proposals",
        "figures": f"{branding.SLUG}.grounding.figures",
        "unmatched": f"{branding.SLUG}.grounding.unmatched",
        "unknown_citations": f"{branding.SLUG}.grounding.unknown_citations",
    }
)
LOOP_KEYS = frozenset(LOOP.values())
ALLOWED_KEYS = HTTP_KEYS | LOOP_KEYS
# exception.message and exception.stacktrace carry the text; the type does not.
ALLOWED_EVENTS: Mapping[str, frozenset[str]] = MappingProxyType(
    {"exception": frozenset({"exception.type"})}
)
ALLOWED_RESOURCE_KEYS = frozenset({"service.name"})
# http.method values kept as they are; any other becomes OTHER_METHOD, as the
# instrumentation itself does by default.
KNOWN_METHODS = frozenset(
    {"CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE"}
)
OTHER_METHOD = "_OTHER"
# The name of a span whose name is not method plus route.
REDACTED_NAME = "redacted"


# OpenTelemetry's HTTP instrumentations copy the headers these variables name into span
# attributes: the allowlist drops them, plaintext would print them (the dev login's
# session cookie among them). Timur's answer 5 to the PR 7 questions.
CAPTURE_PREFIX = "OTEL_INSTRUMENTATION_HTTP_CAPTURE_HEADERS_"


def capture_variables(environ: Mapping[str, str]) -> list[str]:
    """The names, sorted, of every header-capture variable set in environ, in any case."""
    return sorted(name for name in environ if name.upper().startswith(CAPTURE_PREFIX))


class PlaintextRefused(ValueError):
    """trace_plaintext at "1" where it is not allowed. The message names the variable
    (PLAINTEXT), never a value."""


class EmptyPropagator(TextMapPropagator):
    """Extracts nothing and injects nothing: inbound trace context is never adopted.

    An empty CompositePropagator would return no context at all, which breaks span
    creation; this returns a fresh, empty one.
    """

    def extract(
        self,
        carrier: CarrierT,
        context: Context | None = None,
        getter: Getter[CarrierT] = default_getter,
    ) -> Context:
        return context if context is not None else Context()

    def inject(
        self,
        carrier: CarrierT,
        context: Context | None = None,
        setter: Setter[CarrierT] = default_setter,
    ) -> None:
        return None

    @property
    def fields(self) -> set[str]:
        return set()


def current_trace_id() -> str | None:
    context = trace.get_current_span().get_span_context()
    return trace.format_trace_id(context.trace_id) if context.is_valid else None


class SecureIdGenerator(IdGenerator):
    """Trace and span ids from `secrets`. The SDK's default uses `random`, whose state
    can be recovered from enough outputs, and X-Trace-Id hands one out per response."""

    def generate_span_id(self) -> int:
        span_id = 0
        while span_id == trace.INVALID_SPAN_ID:
            span_id = secrets.randbits(64)
        return span_id

    def generate_trace_id(self) -> int:
        trace_id = 0
        while trace_id == trace.INVALID_TRACE_ID:
            trace_id = secrets.randbits(128)
        return trace_id


def _keep(attributes: Mapping[str, object] | None, allowed: frozenset[str]) -> dict:
    return {key: value for key, value in (attributes or {}).items() if key in allowed}


def _attributes(span: ReadableSpan) -> dict:
    kept = _keep(span.attributes, ALLOWED_KEYS)
    # With OTEL_PYTHON_INSTRUMENTATION_HTTP_CAPTURE_ALL_METHODS the raw method token,
    # which the client chooses, lands here; only standard methods pass.
    if "http.method" in kept and kept["http.method"] not in KNOWN_METHODS:
        kept["http.method"] = OTHER_METHOD
    return kept


def _name(span: ReadableSpan, attributes: Mapping[str, object]) -> str:
    method, route = attributes.get("http.method"), attributes.get("http.route")
    # The instrumentation names a span "<method> <route>", or "<method>" without a
    # route, and uses "HTTP" for methods it does not know.
    names = {f"{verb} {route}" if route else str(verb) for verb in (method, "HTTP") if verb}
    return span.name if span.name in names else REDACTED_NAME


def _without_state(context: SpanContext | None) -> SpanContext | None:
    # Trace state is vendor text, and inbound tracestate headers are its source.
    if context is None:
        return None
    return SpanContext(
        trace_id=context.trace_id,
        span_id=context.span_id,
        is_remote=context.is_remote,
        trace_flags=context.trace_flags,
    )


def redact(span: ReadableSpan) -> ReadableSpan:
    events = [
        Event(event.name, _keep(event.attributes, ALLOWED_EVENTS[event.name]), event.timestamp)
        for event in span.events
        if event.name in ALLOWED_EVENTS
    ]
    attributes = _attributes(span)
    return ReadableSpan(
        name=_name(span, attributes),
        context=_without_state(span.context),
        parent=_without_state(span.parent),
        resource=Resource(_keep(span.resource.attributes, ALLOWED_RESOURCE_KEYS)),
        attributes=attributes,
        events=events,
        links=(),
        kind=span.kind,
        status=Status(span.status.status_code),
        start_time=span.start_time,
        end_time=span.end_time,
        instrumentation_scope=span.instrumentation_scope,
    )


class AllowlistExporter(SpanExporter):
    """Passes each span through redact() to the inner exporter."""

    def __init__(self, inner: SpanExporter) -> None:
        self.inner = inner

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        return self.inner.export([redact(span) for span in spans])

    def shutdown(self) -> None:
        self.inner.shutdown()

    def force_flush(self, timeout_millis: int = 30000) -> bool:
        return self.inner.force_flush(timeout_millis)


def _console() -> ConsoleSpanExporter:
    # One JSON object per line, to the stdout of the moment (not of import time).
    return ConsoleSpanExporter(out=sys.stdout, formatter=lambda span: span.to_json(None) + "\n")


def exporter_chain(
    settings: Settings, bind_host: str | None, inner: SpanExporter | None = None
) -> SpanExporter:
    """AllowlistExporter(inner), inner defaulting to the console.

    With trace_plaintext at "1" the console exporter is returned unwrapped, and only when the
    entry point binds exactly 127.0.0.1. Anything else raises PlaintextRefused.
    """
    exporter = _console() if inner is None else inner
    if not settings.trace_plaintext_on:
        return AllowlistExporter(exporter)
    if type(exporter) is not ConsoleSpanExporter:
        raise PlaintextRefused(f"{PLAINTEXT}=1 is allowed with the console exporter only")
    if bind_host != LOOPBACK:
        raise PlaintextRefused(
            f"{PLAINTEXT}=1 is allowed only when the entry point binds 127.0.0.1"
        )
    capture = capture_variables(os.environ)
    if capture:
        raise PlaintextRefused(
            f"{PLAINTEXT}=1 is refused while {', '.join(capture)} is set: the spans would"
            " carry the captured headers, the session cookie among them (ADR 0007)"
        )
    return exporter


def build_tracer_provider(
    settings: Settings, bind_host: str | None, inner: SpanExporter | None = None
) -> TracerProvider:
    # A plain Resource: Resource.create() would merge OTEL_RESOURCE_ATTRIBUTES and
    # OTEL_SERVICE_NAME from the environment. Spans export as they end (local console).
    provider = TracerProvider(
        resource=Resource({"service.name": branding.SLUG}), id_generator=SecureIdGenerator()
    )
    provider.add_span_processor(SimpleSpanProcessor(exporter_chain(settings, bind_host, inner)))
    return provider


def instrument(app: FastAPI, provider: TracerProvider) -> None:
    propagate.set_global_textmap(EmptyPropagator())
    FastAPIInstrumentor.instrument_app(
        app,
        tracer_provider=provider,
        meter_provider=NoOpMeterProvider(),
        # An explicit empty list, so OTEL_PYTHON_FASTAPI_EXCLUDED_URLS cannot switch
        # tracing, and with it X-Trace-Id, off for a route.
        excluded_urls="",
        exclude_spans=["receive", "send"],
    )

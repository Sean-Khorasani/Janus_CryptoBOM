package grpcserver

import (
	"context"
	"sync/atomic"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/janus-cbom/janus/server/internal/telemetry"
)

// grpcTracer is the process-wide tracer used by the stateless gRPC
// interceptor functions; SetTracer stores it when a Server is configured.
var grpcTracer atomic.Pointer[telemetry.Tracer]

// SetTracer attaches an OTLP tracer for gRPC spans (nil disables tracing).
func (s *Server) SetTracer(t *telemetry.Tracer) {
	s.tracer = t
	grpcTracer.Store(t)
}

// CloseTelemetry flushes the gRPC tracer on shutdown.
func (s *Server) CloseTelemetry(ctx context.Context) {
	if s.tracer != nil {
		s.tracer.Shutdown(ctx)
	}
}

func incomingTraceparent(ctx context.Context) string {
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if vals := md.Get("traceparent"); len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

// startGRPCSpan derives the parent trace context from incoming metadata and
// starts a server span for the RPC.
func startGRPCSpan(t *telemetry.Tracer, ctx context.Context, fullMethod string) (context.Context, *telemetry.Span) {
	if t == nil {
		return ctx, nil
	}
	ctx = telemetry.ContextWithTraceparent(ctx, incomingTraceparent(ctx))
	ctx, span := t.StartSpan(ctx, "gRPC "+fullMethod, 2)
	if span != nil {
		span.SetAttr("rpc.system", "grpc")
		span.SetAttr("rpc.service", fullMethod)
	}
	return ctx, span
}

// TraceUnaryInterceptor returns a gRPC unary server interceptor that records
// one span per RPC into the tracer configured via Server.SetTracer.
func TraceUnaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		ctx, span := startGRPCSpan(grpcTracer.Load(), ctx, info.FullMethod)
		resp, err := handler(ctx, req)
		if span != nil {
			if err != nil {
				span.End(status.Code(err).String())
			} else {
				span.End("")
			}
		}
		return resp, err
	}
}

// TraceStreamInterceptor returns a gRPC stream server interceptor that wraps
// stream contexts with the incoming trace context and spans the stream.
func TraceStreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx, span := startGRPCSpan(grpcTracer.Load(), ss.Context(), info.FullMethod)
		wrapped := &traceServerStream{ServerStream: ss, ctx: ctx}
		err := handler(srv, wrapped)
		if span != nil {
			if err != nil {
				span.End(status.Code(err).String())
			} else {
				span.End("")
			}
		}
		return err
	}
}

type traceServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (w *traceServerStream) Context() context.Context { return w.ctx }

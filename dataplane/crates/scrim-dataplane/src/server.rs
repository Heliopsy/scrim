// SPDX-License-Identifier: AGPL-3.0-only

//! The gRPC service the control plane calls, served on the connection it handed down (an
//! inherited socket on Unix, stdin and stdout with `--stdio`).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use scrim_proto::v1;
use scrim_proto::v1::data_plane_server::{DataPlane, DataPlaneServer};
use scrim_proto::wipe::WipeBodies;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::oneshot;
use tokio_stream::{Stream, StreamExt};
use tonic::transport::server::Connected;
use tonic::{Request, Response, Status, Streaming};

use crate::VERSION;
use crate::engine::Shared;
use crate::harden::Hardening;
use crate::policy;
use crate::settings::Settings;

/// Serves the control plane on `stream` until the control plane closes its
/// end, then returns. Returning means the process must exit: a data plane
/// without its control plane refuses all traffic.
pub async fn run<S>(stream: S, hardening: Hardening) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let shared = Shared::with_settings(&Settings::from_env()).map_err(io::Error::other)?;
    serve(stream, Arc::new(shared), hardening).await
}

/// [`run`] on the socket inherited from the control plane.
#[cfg(unix)]
pub async fn run_socket(
    stream: std::os::unix::net::UnixStream,
    hardening: Hardening,
) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    run(tokio::net::UnixStream::from_std(stream)?, hardening).await
}

/// [`run`] on stdin (from the control plane) and stdout (to it). EOF on stdin is the control
/// plane closing its end.
pub async fn run_stdio(hardening: Hardening) -> io::Result<()> {
    run(crate::transport::stdio(), hardening).await
}

/// Serves `stream` with the given shared state. Used by [`run`] and tests.
pub async fn serve<S>(stream: S, shared: Arc<Shared>, hardening: Hardening) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (closed_tx, closed_rx) = oneshot::channel();
    let conn = ParentConn {
        inner: stream,
        closed: Some(closed_tx),
    };
    // Yield the one connection, then never end: tonic stops accepting when
    // the incoming stream ends, and the shutdown signal is the connection
    // closing instead.
    let incoming = tokio_stream::once(Ok::<_, io::Error>(conn)).chain(tokio_stream::pending());
    let svc = Service {
        shared: Arc::clone(&shared),
        hardening,
    };
    let result = tonic::transport::Server::builder()
        .add_service(WipeBodies(DataPlaneServer::new(svc)))
        .serve_with_incoming_shutdown(incoming, async {
            let _ = closed_rx.await;
        })
        .await;
    shared.shutdown(); // drops the dictionary now, zeroing it
    result.map_err(io::Error::other)
}

/// The inherited connection. Dropping it (when hyper finishes the
/// connection) signals shutdown.
struct ParentConn<S> {
    inner: S,
    closed: Option<oneshot::Sender<()>>,
}

impl<S> Drop for ParentConn<S> {
    fn drop(&mut self) {
        if let Some(tx) = self.closed.take() {
            let _ = tx.send(());
        }
    }
}

impl<S> Connected for ParentConn<S> {
    type ConnectInfo = ();
    fn connect_info(&self) -> Self::ConnectInfo {}
}

impl<S: AsyncRead + Unpin> AsyncRead for ParentConn<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ParentConn<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    // h2 copies a DATA frame into its write buffer unless the transport takes
    // vectored writes and the frame is at least 256 bytes; that copy is not
    // zeroed, so keep the inner stream's vectored writes visible.
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct Service {
    shared: Arc<Shared>,
    hardening: Hardening,
}

fn check(protocol: u32) -> Result<(), Status> {
    if protocol == v1::PROTOCOL {
        Ok(())
    } else {
        Err(Status::failed_precondition(format!(
            "protocol {protocol} is not supported; this data plane speaks {}",
            v1::PROTOCOL
        )))
    }
}

type BoxStream<T> = Pin<Box<dyn Stream<Item = Result<T, Status>> + Send + 'static>>;

#[tonic::async_trait]
impl DataPlane for Service {
    async fn hello(
        &self,
        req: Request<v1::HelloRequest>,
    ) -> Result<Response<v1::HelloResponse>, Status> {
        let req = req.into_inner();
        check(req.protocol)?;
        tracing::info!(
            control_plane = req.control_plane_version.as_str(),
            ask_withdraw = req.ask_withdraw,
            "control plane connected"
        );
        // Every Hello says it again: a control plane that reattaches may be older.
        self.shared.asks.set_withdraw(req.ask_withdraw);
        Ok(Response::new(v1::HelloResponse {
            protocol: v1::PROTOCOL,
            data_plane_version: VERSION.to_owned(),
            pid: std::process::id(),
            applied_snapshot_version: self.applied_version(),
            memory_locked: self.hardening.memory_locked,
            dumpable: self.hardening.dumpable,
        }))
    }

    async fn apply_snapshot(
        &self,
        req: Request<v1::Snapshot>,
    ) -> Result<Response<v1::ApplySnapshotResponse>, Status> {
        let snap = req.into_inner();
        check(snap.protocol)?;
        match self.shared.apply(snap).await {
            Ok((version, count)) => {
                tracing::info!(version, values = count, "snapshot applied");
                Ok(Response::new(v1::ApplySnapshotResponse {
                    protocol: v1::PROTOCOL,
                    applied_version: version,
                    value_count: count,
                }))
            }
            Err(e) => {
                let e = e.to_string();
                tracing::warn!(reason = e.as_str(), "snapshot rejected");
                Err(Status::invalid_argument(e))
            }
        }
    }

    type EventsStream = BoxStream<v1::EventBatch>;

    async fn events(
        &self,
        req: Request<v1::EventsRequest>,
    ) -> Result<Response<Self::EventsStream>, Status> {
        check(req.into_inner().protocol)?;
        let sub = self
            .shared
            .events
            .subscribe()
            .ok_or_else(|| Status::failed_precondition("events already have a subscriber"))?;
        let stream = futures_unfold(sub);
        Ok(Response::new(Box::pin(stream)))
    }

    type AsksStream = BoxStream<v1::AskRequest>;

    async fn asks(
        &self,
        req: Request<Streaming<v1::AskAnswer>>,
    ) -> Result<Response<Self::AsksStream>, Status> {
        let mut answers = req.into_inner();
        let rx = self
            .shared
            .asks
            .attach()
            .ok_or_else(|| Status::failed_precondition("asks already attached"))?;
        let shared = Arc::clone(&self.shared);
        tokio::spawn(async move {
            while let Some(Ok(a)) = answers.next().await {
                if a.protocol == v1::PROTOCOL {
                    shared.asks.answer(a);
                }
            }
            shared.asks.detach();
        });
        let out = tokio_stream::wrappers::ReceiverStream::new(rx).map(Ok);
        Ok(Response::new(Box::pin(out)))
    }

    async fn status(
        &self,
        req: Request<v1::StatusRequest>,
    ) -> Result<Response<v1::StatusResponse>, Status> {
        check(req.into_inner().protocol)?;
        let snap = self.shared.snapshot.load_full();
        let listeners = self.shared.listeners.status();
        let proxy = self.shared.tool_proxy.status();
        let proxy_ok = proxy.ready || !self.shared.listeners.serves_tool_proxy();
        let tool_proxy = v1::ToolProxyStatus {
            ready: proxy.ready,
            snapshot_version: proxy.snapshot_version.unwrap_or(0),
            unsupported_destinations: proxy.unsupported_destinations.into_iter().collect(),
            cached_leaves: u32::try_from(proxy.cached_leaves).unwrap_or(u32::MAX),
        };
        Ok(Response::new(v1::StatusResponse {
            protocol: v1::PROTOCOL,
            ready: snap.is_some() && proxy_ok && listeners.iter().all(|l| l.bound),
            applied_snapshot_version: snap.as_ref().map_or(0, |s| s.version),
            value_count: snap.as_ref().map_or(0, |s| {
                u32::try_from(s.applied.values.len()).unwrap_or(u32::MAX)
            }),
            memory_locked: self.hardening.memory_locked,
            dumpable: self.hardening.dumpable,
            listeners,
            data_plane_version: VERSION.to_owned(),
            ca_trust_bundle_pem: self.shared.tool_proxy.ca().trust_bundle_pem(),
            tool_proxy: Some(tool_proxy),
            redaction: snap.as_ref().map(|s| s.applied.redaction_status()),
            policy_engine: policy::ENGINE.to_owned(),
        }))
    }

    async fn metrics(
        &self,
        req: Request<v1::MetricsRequest>,
    ) -> Result<Response<v1::MetricsResponse>, Status> {
        check(req.into_inner().protocol)?;
        Ok(Response::new(
            self.shared
                .metrics
                .as_ref()
                .map_or_else(crate::metrics::disabled, |m| {
                    m.export(self.shared.events.dropped_total())
                }),
        ))
    }

    async fn redact(
        &self,
        req: Request<v1::RedactRequest>,
    ) -> Result<Response<v1::RedactResponse>, Status> {
        let req = req.into_inner();
        check(req.protocol)?;
        let bundle = self
            .shared
            .snapshot
            .load_full()
            .ok_or_else(|| Status::failed_precondition("no snapshot applied yet"))?;
        // The core is CPU-bound over the whole text: keep it off the runtime's workers.
        tokio::task::spawn_blocking(move || redact_text(&bundle, &req.text))
            .await
            .map_err(|_| Status::internal("redaction task failed"))?
            .map(Response::new)
    }

    type CapturesStream = BoxStream<v1::CaptureRequest>;

    async fn captures(
        &self,
        req: Request<Streaming<v1::CaptureResult>>,
    ) -> Result<Response<Self::CapturesStream>, Status> {
        let mut results = req.into_inner();
        let rx = self
            .shared
            .captures
            .attach()
            .ok_or_else(|| Status::failed_precondition("captures already attached"))?;
        let shared = Arc::clone(&self.shared);
        tokio::spawn(async move {
            while let Some(Ok(r)) = results.next().await {
                if r.protocol == v1::PROTOCOL {
                    shared.captures.result(r);
                }
            }
            shared.captures.detach();
        });
        let out = tokio_stream::wrappers::ReceiverStream::new(rx).map(Ok);
        Ok(Response::new(Box::pin(out)))
    }

    type CertificateChecksStream = BoxStream<v1::CertificateCheckRequest>;

    async fn certificate_checks(
        &self,
        req: Request<Streaming<v1::CertificateCheckResult>>,
    ) -> Result<Response<Self::CertificateChecksStream>, Status> {
        let mut results = req.into_inner();
        let rx =
            self.shared.certchecks.attach().ok_or_else(|| {
                Status::failed_precondition("certificate checks already attached")
            })?;
        let shared = Arc::clone(&self.shared);
        tokio::spawn(async move {
            while let Some(Ok(r)) = results.next().await {
                shared.certchecks.result(r);
            }
            shared.certchecks.detach();
        });
        let out = tokio_stream::wrappers::ReceiverStream::new(rx).map(Ok);
        Ok(Response::new(Box::pin(out)))
    }
}

/// Redacts `text` with the bundle's redactor, then checks the result with its guard, exactly as a
/// provider request body is. A repaired result is returned repaired; a withheld one is an error.
/// Intermediate buffers that may still hold a value are zeroed.
fn redact_text(bundle: &crate::engine::Bundle, text: &[u8]) -> Result<v1::RedactResponse, Status> {
    use zeroize::Zeroize;

    let llm = &bundle.llm;
    let mut out = Vec::with_capacity(text.len());
    let Ok(report) = llm.redactor.redact(text, &mut out) else {
        out.zeroize();
        return Err(Status::internal("redaction failed; the text is withheld"));
    };
    let mut refs: Vec<String> = report.refs.iter().map(|r| r.as_str().to_owned()).collect();
    let mut replacements = report.replacements;
    match llm.guard.check(&out).map(scrim_llm::GuardVerdict::strict) {
        Ok(scrim_llm::GuardVerdict::Clean) => {}
        Ok(scrim_llm::GuardVerdict::Repaired { bytes, refs: more }) => {
            out.zeroize();
            out = bytes;
            replacements = replacements.saturating_add(more.len());
            for r in more {
                if !refs.iter().any(|x| x == r.as_str()) {
                    refs.push(r.as_str().to_owned());
                }
            }
        }
        Ok(scrim_llm::GuardVerdict::Refused { .. } | scrim_llm::GuardVerdict::Degraded(_))
        | Err(_) => {
            out.zeroize();
            return Err(Status::failed_precondition(
                "the guard found a known value it could not repair; the text is withheld",
            ));
        }
    }
    Ok(v1::RedactResponse {
        protocol: v1::PROTOCOL,
        text: out,
        replacements: u32::try_from(replacements).unwrap_or(u32::MAX),
        refs,
        snapshot_version: bundle.version,
    })
}

impl Service {
    fn applied_version(&self) -> u64 {
        self.shared.applied_version()
    }
}

/// Turns the subscriber into a stream of batches.
fn futures_unfold(
    sub: crate::events::Subscriber,
) -> impl Stream<Item = Result<v1::EventBatch, Status>> {
    let (tx, rx) = tokio::sync::mpsc::channel(4);
    tokio::spawn(async move {
        let mut sub = sub;
        while let Some(batch) = sub.next_batch().await {
            if tx.send(Ok(batch)).await.is_err() {
                break;
            }
        }
    });
    tokio_stream::wrappers::ReceiverStream::new(rx)
}

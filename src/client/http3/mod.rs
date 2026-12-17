// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

pub mod body;
pub mod connection;

use super::{
    Http2Client, HttpBody, HttpClient, HttpResponse, RequestHandler, log_and_execute_request,
    redact_headers,
};
use crate::args::{RequestArgs, TlsConfig};
use crate::client::Resolver;
use crate::client::cert::{TlsConnectionHook, load_rpk_spki};
use crate::client::request::REQUEST_TIMEOUT_SECONDS;

use body::H3Body;
use bytes::Bytes;
use color_eyre::eyre::{Result, WrapErr, eyre};
use connection::SendRequest;
use foundations::telemetry::log;
use http::Request;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::mpsc::UnboundedSender;
use tokio_quiche::http3::settings::Http3Settings;
use tokio_quiche::quic::{self, ConnectionHook, ConnectionShutdownBehaviour};
use tokio_quiche::quiche::{ConnectionId, WireErrorCode};
use tokio_quiche::settings::{
    CertificateKind, ConnectionParams, Hooks, QuicSettings, TlsCertificatePaths,
};
use tokio_quiche::{ClientH3Connection, ClientH3Driver};
use url::Url;

#[derive(Clone)]
pub struct Http3Client {
    quic_settings: QuicSettings,
    resolver: Resolver,
}

struct Http3Connection {
    _scid: Arc<ConnectionId<'static>>,
    request_sender: SendRequest,
    shutdown: UnboundedSender<ConnectionShutdownBehaviour>,
}

impl Http3Connection {
    pub fn _scid(&self) -> &ConnectionId<'static> {
        &self._scid
    }
}

struct H3ConnectStream {
    body: H3Body,
    _connection: Http3Connection,
}

impl AsyncRead for H3ConnectStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().body).poll_read(cx, buf)
    }
}

impl AsyncWrite for H3ConnectStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().body).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().body).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().body).poll_shutdown(cx)
    }
}

impl HttpClient for Http3Client {
    async fn send_request(
        &self,
        args: RequestArgs,
        tls_config: &TlsConfig,
    ) -> Result<HttpResponse> {
        if let Some(proxy_url) = args.proxy_connect.clone() {
            let proxy_tls_config = args.proxy_tls_config.as_ref().unwrap_or(tls_config);
            log::debug!(
                "Proxy CONNECT option detected, using HTTP/3 tunnel through proxy: {} to connect to target: {}",
                proxy_url,
                args.url
            );
            let connection = self
                .new_connection(proxy_url, proxy_tls_config)
                .await
                .wrap_err("Failed to establish HTTP/3 connection to proxy")?;
            log::info!("[HTTP/3] Proxy connection ready";
                "certs" => format!("{:?}", proxy_tls_config)
            );

            log::info!("[CONNECT] Requesting tunnel"; "target" => args.url.clone());
            let stream = self
                .connect(connection, args.url.clone(), args.proxy_header.clone())
                .await
                .wrap_err("Failed to establish HTTP/3 CONNECT tunnel to target through proxy")?;

            return Http2Client::send_request_over_tunnel(stream, args, tls_config).await;
        }

        let connection = self
            .new_connection(args.url.clone(), tls_config)
            .await
            .wrap_err("Failed to establish HTTP/3 connection")?;
        log::info!("[HTTP/3] Connection ready";
            "certs" => format!("{:?}", tls_config)
        );

        let request =
            RequestHandler::build_request_wrapper(args).wrap_err("Failed to create request")?;
        log_and_execute_request(request, |req| self.execute(req, connection))
            .await
            .wrap_err("Failed to execute HTTP/3 request")
    }
}

impl Http3Client {
    pub async fn new(resolver: &Resolver) -> Result<Self> {
        let mut settings = QuicSettings::default();
        settings.verify_peer = true;
        settings.handshake_timeout = Some(std::time::Duration::from_secs(REQUEST_TIMEOUT_SECONDS));
        log::debug!(
            "Initialized default QUIC settings for HTTP/3 Client";
            "settings" => format!("{:?}", settings)
        );

        Ok(Self {
            quic_settings: settings,
            resolver: resolver.clone(),
        })
    }

    async fn new_connection(
        &self,
        peer: String,
        tls_config: &TlsConfig,
    ) -> Result<Http3Connection> {
        let (dummy_tls, hooks) = self.configure_tls(tls_config)?;
        let peer_url = Url::parse(&peer)?;
        let params: ConnectionParams<'_> =
            ConnectionParams::new_client(self.quic_settings.clone(), dummy_tls, hooks.clone());
        let client = self
            .start_connection(&peer_url, params)
            .await
            .wrap_err(format!(
                "Http3Client failed to start connection to {}",
                peer_url
            ))?;
        Ok(client)
    }

    fn configure_tls(
        &self,
        tls_config: &TlsConfig,
    ) -> Result<(Option<TlsCertificatePaths<'_>>, Hooks)> {
        if tls_config.cacert.is_some() && tls_config.rpk.is_some() {
            return Err(eyre!(
                "Cannot configure both a CA certificate (--cacert) and a Raw Public Key (--rpk)"
            ));
        }
        if let Some(rpk_path) = &tls_config.rpk {
            // Validate upfront so bad paths or malformed keys surface a clear error
            // instead of returning None from ConnectionHook::create_custom_ssl_context_builder.
            load_rpk_spki(rpk_path)?;
        }

        let (dummy_tls, connection_hook) = if !tls_config.is_empty() {
            let tls = TlsCertificatePaths {
                cert: "",
                private_key: "",
                kind: CertificateKind::X509,
            };
            let hook = Arc::new(TlsConnectionHook {
                tls_config: tls_config.clone(),
            }) as Arc<dyn ConnectionHook + Send + Sync>;
            (Some(tls), Some(hook))
        } else {
            (None, None)
        };
        let hooks = Hooks { connection_hook };
        Ok((dummy_tls, hooks))
    }

    async fn start_connection(
        &self,
        url: &Url,
        params: ConnectionParams<'_>,
    ) -> Result<Http3Connection> {
        let addresses = self
            .resolver
            .resolve_url(url)
            .await
            .wrap_err_with(|| format!("Failed to resolve peer address for {url}"))?;

        let peer_addr = addresses
            .first()
            .ok_or_else(|| eyre!("Resolved {url} to zero addresses"))?;

        log::info!(
            "Resolved addresses for {url}, choosing {peer_addr}";
            "addresses" => format!("{addresses:?}")
        );

        let bind_addr = match peer_addr {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };

        let socket = tokio::net::UdpSocket::bind(bind_addr)
            .await
            .wrap_err(format!("Failed to bind UDP socket to {}", bind_addr))?;
        log::debug!("Bound UDP socket to {}", bind_addr);

        socket.connect(peer_addr).await.wrap_err(format!(
            "Failed to connect UDP socket {} to peer address {}",
            bind_addr, peer_addr
        ))?;
        let socket = tokio_quiche::socket::Socket::try_from(socket)?;

        log::info!("[HTTP/3 UDP] Set up socket connection");

        let client = {
            let host = url.host_str();
            let (h3_driver, h3_driver_channel) = ClientH3Driver::new(Http3Settings::default());
            log::info!(
                "[HTTP/3 QUIC] Starting connection, {}",
                if let Some(timeout) = params.settings.handshake_timeout {
                    format!("timeout in {} seconds", timeout.as_secs())
                } else {
                    "No timeout configured".to_string()
                }
            );
            log::debug!("Using QUIC connection parameters: {:?}", params);
            let quic_connection = quic::connect_with_config(socket, host, &params, h3_driver)
                .await
                .map_err(|e| {
                    eyre!("Failed to connect with QUIC. Are you missing certificates? {e}")
                })?;

            let h3_over_quic = ClientH3Connection::new(quic_connection, h3_driver_channel);
            connection::Connection::new_with_connection(h3_over_quic)
        };
        let scid = Arc::new(client.quic_connection.scid().to_owned());
        let request_sender = client.request_sender();
        let shutdown = client.client_shutdown_sender();
        log::add_fields!("quic_scid" => format!("{:.16}", format!("{:?}", scid))); // only print first 16 digits
        log::info!("[HTTP/3 QUIC] Established connection");

        tokio::spawn({
            async move {
                if let Err(error) = client.run().await {
                    log::error!(
                        "[HTTP/3 DRIVER] connect: h3 connection errored: {:?}",
                        error
                    );
                } else {
                    log::debug!("[HTTP/3 DRIVER] connect: h3 connection shutdown");
                };
            }
        });

        Ok(Http3Connection {
            _scid: scid,
            request_sender,
            shutdown,
        })
    }

    async fn connect(
        &self,
        connection: Http3Connection,
        target: String,
        headers: Vec<String>,
    ) -> Result<H3ConnectStream> {
        let request = RequestHandler::build_request("CONNECT", target.clone(), headers, None)?;

        log::debug!("Connect request created";
            "uri" => request.uri().to_string(),
            "headers" => format!("{:?}", redact_headers(request.headers()))
        );

        let response = tokio::time::timeout(
            std::time::Duration::from_secs(REQUEST_TIMEOUT_SECONDS),
            connection.request_sender.send_request(request),
        )
        .await
        .map_err(|_| {
            eyre!(
                "HTTP/3 CONNECT to {} timed out after {}s",
                target,
                REQUEST_TIMEOUT_SECONDS
            )
        })?
        .map_err(|e| eyre!("Failed to send HTTP/3 CONNECT request to {}: {e}", target))?;

        if !response.status().is_success() {
            return Err(eyre!(
                "CONNECT to {} failed with status: {}",
                target,
                response.status()
            ));
        }

        log::info!("[CONNECT] Response status: {}", response.status());
        log::debug!(
            "Received response to CONNECT request";
            "version" => format!("{:?}", response.version()),
            "status" => response.status().to_string(),
            "headers" => format!("{:?}", redact_headers(response.headers()))
        );

        let body = response.into_body();
        log::info!("[CONNECT] HTTP/3 tunnel established");

        Ok(H3ConnectStream {
            body,
            _connection: connection,
        })
    }

    async fn execute(
        &self,
        request: Request<HttpBody>,
        connection: Http3Connection,
    ) -> Result<HttpResponse> {
        log::info!("[HTTP/3] Sending request");
        let response = connection
            .request_sender
            .send_request(request)
            .await
            .map_err(|e| eyre!("{e}"))?;

        let (version, status, headers) = (
            response.version().clone(),
            response.status().as_u16(),
            response.headers().clone(),
        );

        let body = {
            let mut buf = Vec::new();
            response
                .into_body()
                .read_to_end(&mut buf)
                .await
                .wrap_err("Failed to read H3Body")?;
            Bytes::from(buf)
        };

        Ok(HttpResponse {
            version,
            status,
            headers,
            body,
        })
    }
}

impl Drop for Http3Connection {
    fn drop(&mut self) {
        log::info!(
            "[HTTP/3] Dropping HTTP3Connection, sending shutdown signal (it's fine if the runtime exits before shutdown completes)."
        );
        let _ = self.shutdown.send(ConnectionShutdownBehaviour {
            send_application_close: true,
            error_code: if std::thread::panicking() {
                WireErrorCode::InternalError
            } else {
                WireErrorCode::NoError
            } as _,
            reason: vec![],
        });
    }
}

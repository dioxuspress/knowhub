//! `rustls` 0.23 TLS / mTLS server acceptor using the explicit post-quantum-capable `aws-lc-rs` crypto provider.

use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio_rustls::TlsAcceptor;

use crate::config::TlsPaths;
use crate::error::AppError;

pub fn build_tls_acceptor_from_pem(
  cert_pem: &[u8],
  key_pem: &[u8],
  client_ca_pem: Option<&[u8]>,
) -> Result<TlsAcceptor, AppError> {
  let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());

  let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| AppError::Internal(format!("解析服务端证书链 PEM 失败: {e}")))?;
  if certs.is_empty() {
    return Err(AppError::Internal("服务端证书 PEM 中未找到任何 CERTIFICATE 块".to_string()));
  }

  let private_key = PrivateKeyDer::from_pem_slice(key_pem)
    .map_err(|e| AppError::Internal(format!("解析服务端私钥 PEM 失败: {e}")))?;

  let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
    .with_safe_default_protocol_versions()
    .map_err(|e| AppError::Internal(format!("配置 TLS 协议版本失败: {e}")))?;

  let mut server_cfg = if let Some(ca_bytes) = client_ca_pem {
    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(ca_bytes)
      .collect::<Result<Vec<_>, _>>()
      .map_err(|e| AppError::Internal(format!("解析客户端根 CA PEM 失败: {e}")))?;
    if ca_certs.is_empty() {
      return Err(AppError::Internal(
        "客户端根 CA PEM 为空，拒绝在无信任锚时开启 mTLS".to_string(),
      ));
    }
    let mut roots = RootCertStore::empty();
    for ca in ca_certs {
      roots.add(ca).map_err(|e| AppError::Internal(format!("注入客户端根 CA 失败: {e}")))?;
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
      .build()
      .map_err(|e| AppError::Internal(format!("构造 mTLS 客户端校验器失败: {e}")))?;

    builder
      .with_client_cert_verifier(verifier)
      .with_single_cert(certs, private_key)
      .map_err(|e| AppError::Internal(format!("绑定 mTLS 证书与私钥失败: {e}")))?
  } else {
    builder
      .with_no_client_auth()
      .with_single_cert(certs, private_key)
      .map_err(|e| AppError::Internal(format!("绑定 TLS 证书与私钥失败: {e}")))?
  };

  server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
  Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

pub async fn load_tls_acceptor(paths: &TlsPaths) -> Result<TlsAcceptor, AppError> {
  let cert_pem = tokio::fs::read(&paths.cert_pem)
    .await
    .map_err(|e| AppError::Internal(format!("读取 TLS 证书文件失败: {e}")))?;
  let key_pem = tokio::fs::read(&paths.key_pem)
    .await
    .map_err(|e| AppError::Internal(format!("读取 TLS 私钥文件失败: {e}")))?;
  let client_ca = match &paths.client_ca_pem {
    Some(ca_path) => Some(
      tokio::fs::read(ca_path)
        .await
        .map_err(|e| AppError::Internal(format!("读取 mTLS 客户端 CA 文件失败: {e}")))?,
    ),
    None => None,
  };
  build_tls_acceptor_from_pem(&cert_pem, &key_pem, client_ca.as_deref())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
  use super::*;

  #[test]
  fn rustls_rejects_empty_pem_cleanly_with_explicit_aws_lc_provider() {
    let err = build_tls_acceptor_from_pem(b"", b"", None).err().expect("empty pem must fail");
    assert!(matches!(err, AppError::Internal(_)));
  }
}

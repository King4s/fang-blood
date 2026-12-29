use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};

use fang::json::JsonValue;

use crate::sql_engine::{MemSql, SqlResult};
use crate::std_batteries::crc32_ieee;
use crate::verified_kernel::http_server_kernel;
use crate::wire_proto::{encode_http1_response, parse_http1_request};

/// Disk-persistent SQL database wrapping `MemSql` with a CRC32-framed WAL file
/// governed by `http_server_kernel::wal_file_size_ok`.
pub struct PersistentSqlDb {
    pub path: PathBuf,
    pub db: MemSql,
    pub replayed_frames: usize,
}

impl PersistentSqlDb {
    pub fn open(path: &Path) -> Result<Self, String> {
        let mut db = MemSql::new();
        let mut replayed = 0usize;
        if path.is_file() {
            let bytes = fs::read(path).map_err(|e| e.to_string())?;
            if !http_server_kernel::wal_file_size_ok(bytes.len() as u64) {
                return Err("WAL file exceeds MAX_WAL_FILE_BYTES".into());
            }
            let mut off = 0usize;
            while off + 8 <= bytes.len() {
                let len = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap_or([0; 4])) as usize;
                let crc = u32::from_le_bytes(bytes[off + 4..off + 8].try_into().unwrap_or([0; 4]));
                off += 8;
                if off + len > bytes.len() {
                    break;
                }
                let payload = &bytes[off..off + len];
                off += len;
                if crc32_ieee(payload) != crc {
                    return Err("WAL SQL frame CRC32 mismatch".into());
                }
                let sql = String::from_utf8_lossy(payload).to_string();
                let _ = db.exec(&sql, &[])?;
                replayed += 1;
            }
        }
        Ok(Self { path: path.to_path_buf(), db, replayed_frames: replayed })
    }

    pub fn exec(&mut self, sql: &str) -> Result<SqlResult, String> {
        let res = self.db.exec(sql, &[])?;
        let up = sql.trim().to_ascii_uppercase();
        if !up.starts_with("SELECT") && !up.starts_with("EXPLAIN") {
            let bytes = sql.as_bytes();
            let crc = crc32_ieee(bytes);
            if let Some(parent) = self.path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
                .map_err(|e| e.to_string())?;
            f.write_all(&(bytes.len() as u32).to_le_bytes()).map_err(|e| e.to_string())?;
            f.write_all(&crc.to_le_bytes()).map_err(|e| e.to_string())?;
            f.write_all(bytes).map_err(|e| e.to_string())?;
        }
        Ok(res)
    }

    pub fn wal_bytes(&self) -> u64 {
        fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0)
    }
}

/// Live zero-dependency `std::net::TcpListener` HTTP/1.1 server governed by `http_server_kernel`.
pub fn serve_http_requests(
    listener: &TcpListener,
    routes: &BTreeMap<String, (u16, String)>,
    max_requests: usize,
) -> Result<JsonValue, String> {
    let cap = max_requests.clamp(1, http_server_kernel::MAX_HTTP_CONNS as usize);
    let mut handled = 0usize;
    let mut log = Vec::new();

    while http_server_kernel::http_conns_remaining(handled as u64, cap as u64) > 0 {
        let (mut stream, peer) = listener.accept().map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 8192];
        let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
        if !http_server_kernel::http_req_size_ok(n as u64) {
            let resp = encode_http1_response(400, "Bad Request", "invalid request size");
            let _ = stream.write_all(resp.as_bytes());
            handled += 1;
            continue;
        }
        let raw = String::from_utf8_lossy(&buf[..n]);
        let req = parse_http1_request(&raw)?;
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("GET").to_string();
        let path = req.get("path").and_then(|v| v.as_str()).unwrap_or("/").to_string();
        let key = format!("{} {}", method, path);
        let (status, body) = routes
            .get(&key)
            .or_else(|| routes.get(&path))
            .cloned()
            .unwrap_or_else(|| (404, "not found".into()));
        let safe_status = if http_server_kernel::http_status_valid(status as u64) { status } else { 500 };
        let reason = if safe_status == 200 { "OK" } else if safe_status == 404 { "Not Found" } else { "Status" };
        let resp = encode_http1_response(safe_status, reason, &body);
        stream.write_all(resp.as_bytes()).map_err(|e| e.to_string())?;
        let _ = stream.flush();
        handled += 1;
        log.push(JsonValue::obj(vec![
            ("peer", JsonValue::Str(peer.to_string())),
            ("method", JsonValue::Str(method)),
            ("path", JsonValue::Str(path)),
            ("status", JsonValue::Int(safe_status as i64)),
        ]));
    }

    Ok(JsonValue::obj(vec![
        ("ok", JsonValue::Bool(true)),
        ("requests_handled", JsonValue::Int(handled as i64)),
        ("log", JsonValue::Array(log)),
    ]))
}

// SPDX-License-Identifier: GPL-2.0-only

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use argus_abi::Event;
use rusqlite::{params, Connection};

use crate::enrich::ProcessSnapshot;

pub struct SqliteStore {
    connection: Connection,
    session_id: i64,
    pending: u32,
    in_transaction: bool,
}

impl SqliteStore {
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS sessions (
               id INTEGER PRIMARY KEY,
               started_ns INTEGER NOT NULL,
               ended_ns INTEGER,
               label TEXT,
               device TEXT,
               kernel TEXT,
               config_json TEXT
             );
             CREATE TABLE IF NOT EXISTS processes (
               session_id INTEGER NOT NULL,
               pid INTEGER NOT NULL,
               tgid INTEGER NOT NULL,
               starttime INTEGER NOT NULL,
               ppid INTEGER,
               uid INTEGER,
               gid INTEGER,
               comm TEXT,
               exe TEXT,
               selinux TEXT,
               first_ns INTEGER,
               last_ns INTEGER,
               PRIMARY KEY (session_id, tgid, starttime)
             );
             CREATE TABLE IF NOT EXISTS events (
               session_id INTEGER NOT NULL,
               seq INTEGER NOT NULL,
               ts_ns INTEGER NOT NULL,
               type INTEGER NOT NULL,
               action INTEGER NOT NULL,
               pid INTEGER,
               tgid INTEGER,
               uid INTEGER,
               syscall_nr INTEGER,
               ret INTEGER,
               flags INTEGER,
               path TEXT,
               dev INTEGER,
               ino INTEGER,
               mnt_id INTEGER,
               payload_json TEXT,
               PRIMARY KEY (session_id, seq)
             );
             CREATE TABLE IF NOT EXISTS findings (
               session_id INTEGER NOT NULL,
               rule_id TEXT NOT NULL,
               severity TEXT NOT NULL,
               ts_ns INTEGER NOT NULL,
               pid INTEGER,
               tgid INTEGER,
               uid INTEGER,
               title TEXT,
               evidence_json TEXT
             );
             CREATE TABLE IF NOT EXISTS counters (
               session_id INTEGER NOT NULL,
               cpu INTEGER,
               emitted INTEGER,
               dropped INTEGER,
               filtered INTEGER,
               ring_full INTEGER,
               rate_limited INTEGER,
               state_fail INTEGER,
               path_fail INTEGER
             );
             CREATE TABLE IF NOT EXISTS event_blobs (
               session_id INTEGER NOT NULL,
               seq INTEGER NOT NULL,
               tlv_type INTEGER NOT NULL,
               encoding TEXT NOT NULL,
               data BLOB NOT NULL,
               PRIMARY KEY (session_id, seq, tlv_type)
             );
             CREATE INDEX IF NOT EXISTS events_session_ts
               ON events(session_id, ts_ns);
             CREATE INDEX IF NOT EXISTS events_session_uid_action
               ON events(session_id, uid, type, action);
             CREATE INDEX IF NOT EXISTS events_session_path
               ON events(session_id, path);
             CREATE INDEX IF NOT EXISTS findings_session_rule
               ON findings(session_id, rule_id, ts_ns);",
        )?;

        let started_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as i64;
        let kernel = std::fs::read_to_string("/proc/version")
            .ok()
            .map(|value| value.trim().to_string());
        connection.execute(
            "INSERT INTO sessions(started_ns, label, device, kernel, config_json)
             VALUES(?1, ?2, ?3, ?4, ?5)",
            params![started_ns, "argusd", "", kernel, "{}"],
        )?;
        let session_id = connection.last_insert_rowid();

        Ok(Self {
            connection,
            session_id,
            pending: 0,
            in_transaction: false,
        })
    }

    pub fn insert_event(
        &mut self,
        event: &Event<'_>,
        extra: &str,
        process: Option<&ProcessSnapshot>,
    ) -> rusqlite::Result<()> {
        let header = &event.header;
        let path = event.first_path();
        let (dev, ino, mnt_id) = event
            .semantic_file_identity()
            .map(|(dev, ino, mnt_id)| (dev as i64, ino as i64, mnt_id as i64))
            .unwrap_or((0, 0, 0));
        let payload_json = event.to_json_with_extra(extra);

        if !self.in_transaction {
            self.connection.execute_batch("BEGIN")?;
            self.in_transaction = true;
        }

        self.connection.execute(
            "INSERT OR REPLACE INTO events(
               session_id, seq, ts_ns, type, action, pid, tgid, uid, syscall_nr,
               ret, flags, path, dev, ino, mnt_id, payload_json
             ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                      ?14, ?15, ?16)",
            params![
                self.session_id,
                header.seq as i64,
                header.ts_ns as i64,
                header.event_type as i64,
                header.action as i64,
                header.pid as i64,
                header.tgid as i64,
                header.uid as i64,
                header.syscall_nr as i64,
                header.ret as i64,
                header.flags as i64,
                path,
                dev,
                ino,
                mnt_id,
                payload_json
            ],
        )?;

        if let Some(process) = process {
            self.connection.execute(
                "INSERT INTO processes(
                   session_id, pid, tgid, starttime, ppid, uid, gid, comm, exe,
                   selinux, first_ns, last_ns
                 ) VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?11)
                 ON CONFLICT(session_id, tgid, starttime) DO UPDATE SET
                   first_ns = MIN(processes.first_ns, excluded.first_ns),
                   last_ns = MAX(processes.last_ns, excluded.last_ns),
                   exe = COALESCE(excluded.exe, processes.exe),
                   selinux = COALESCE(excluded.selinux, processes.selinux)",
                params![
                    self.session_id,
                    header.pid as i64,
                    header.tgid as i64,
                    process.starttime as i64,
                    process.ppid as i64,
                    process.uid as i64,
                    process.gid as i64,
                    process.comm,
                    process.exe,
                    process.selinux,
                    header.ts_ns as i64
                ],
            )?;
        }

        for tlv in &event.tlvs {
            if !matches!(tlv.tlv_type, argus_abi::TLV_BUF | argus_abi::TLV_PARCEL) {
                continue;
            }
            self.connection.execute(
                "INSERT OR REPLACE INTO event_blobs(
                   session_id, seq, tlv_type, encoding, data
                 ) VALUES(?1, ?2, ?3, 'raw', ?4)",
                params![
                    self.session_id,
                    header.seq as i64,
                    tlv.tlv_type as i64,
                    tlv.data
                ],
            )?;
        }
        self.pending += 1;
        if self.pending >= 64 {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> rusqlite::Result<()> {
        if self.in_transaction {
            self.connection.execute_batch("COMMIT")?;
            self.in_transaction = false;
        }
        self.pending = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_event() -> Vec<u8> {
        let mut data = vec![0u8; 96 + 56];
        data[0..4].copy_from_slice(&argus_abi::ABI_MAGIC.to_le_bytes());
        data[4..6].copy_from_slice(&argus_abi::ABI_VERSION.to_le_bytes());
        data[6..8].copy_from_slice(&(argus_abi::HDR_LEN as u16).to_le_bytes());
        data[8..10].copy_from_slice(&2u16.to_le_bytes());
        data[10..12].copy_from_slice(&0x0202u16.to_le_bytes());
        data[16..24].copy_from_slice(&7u64.to_le_bytes());
        data[24..32].copy_from_slice(&9u64.to_le_bytes());
        data[36..40].copy_from_slice(&1234u32.to_le_bytes());
        data[40..44].copy_from_slice(&1234u32.to_le_bytes());
        data[48..52].copy_from_slice(&10123u32.to_le_bytes());
        data[80..83].copy_from_slice(b"app");
        data
    }

    #[test]
    fn writes_sqlite_event() {
        let mut store = SqliteStore::open(Path::new(":memory:")).unwrap();
        let data = sample_event();
        let event = Event::parse(&data).unwrap();
        store.insert_event(&event, "\"test\":true", None).unwrap();
        store.flush().unwrap();

        let count: i64 = store
            .connection
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
        let payload: String = store
            .connection
            .query_row("SELECT payload_json FROM events", [], |row| row.get(0))
            .unwrap();
        assert!(payload.contains("\"test\":true"));
    }
}

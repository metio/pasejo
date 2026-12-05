// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! An in-memory SQLite connection for the tests, the native stand-in for a
//! Durable Object's `ctx.storage.sql`.

use std::cell::{Cell, RefCell};
use std::future::Future;
use std::sync::Arc;

use anyhow::bail;
use pasejo_protocol::composite::{CompositeKey, EcdsaKey, MlDsaKey};
use pasejo_protocol::envelope::{PublicKey, Signer as _};
use pasejo_server_core::storage::StorageError;
use rusqlite::types::ValueRef;

use crate::sql::{AsyncConnection, Connection, Row, Value};

/// One in-memory SQLite database.
pub struct Memory {
    connection: RefCell<rusqlite::Connection>,
    /// Whether a transaction is open; Durable Objects nest none either.
    open: Cell<bool>,
}

impl Memory {
    pub fn new() -> Self {
        Self {
            connection: RefCell::new(rusqlite::Connection::open_in_memory().unwrap()),
            open: Cell::new(false),
        }
    }
}

impl Connection for Memory {
    fn exec(&self, sql: &str, params: Vec<Value>) -> anyhow::Result<Vec<Row>> {
        let connection = self.connection.borrow();
        let mut statement = connection.prepare(sql)?;
        if statement.parameter_count() != params.len() {
            bail!(
                "{} parameters for {} placeholders",
                params.len(),
                statement.parameter_count()
            );
        }
        let columns: Arc<[String]> = statement
            .column_names()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let params = params.into_iter().map(|value| match value {
            Value::Null => rusqlite::types::Value::Null,
            Value::Integer(value) => rusqlite::types::Value::Integer(value),
            Value::Text(text) => rusqlite::types::Value::Text(text),
            Value::Blob(bytes) => rusqlite::types::Value::Blob(bytes),
        });
        let mut rows = statement.query(rusqlite::params_from_iter(params))?;
        let mut answered = Vec::new();
        while let Some(row) = rows.next()? {
            let mut values = Vec::with_capacity(columns.len());
            for index in 0..columns.len() {
                values.push(match row.get_ref(index)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(value) => Value::Integer(value),
                    ValueRef::Real(value) => bail!("real value {value}"),
                    ValueRef::Text(text) => Value::Text(String::from_utf8(text.to_vec())?),
                    ValueRef::Blob(bytes) => Value::Blob(bytes.to_vec()),
                });
            }
            answered.push(Row::new(Arc::clone(&columns), values));
        }
        Ok(answered)
    }

    fn transaction<T, E>(&self, body: impl FnOnce() -> Result<T, E>) -> Result<T, E>
    where
        E: From<StorageError>,
    {
        assert!(!self.open.replace(true), "nested transaction");
        let begin = self
            .connection
            .borrow()
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|error| StorageError::from(anyhow::Error::from(error)));
        let result = begin.map_err(E::from).and_then(|()| body());
        let end = if result.is_ok() { "COMMIT" } else { "ROLLBACK" };
        let ended = self.connection.borrow().execute_batch(end);
        self.open.set(false);
        let value = result?;
        ended.map_err(|error| E::from(StorageError::from(anyhow::Error::from(error))))?;
        Ok(value)
    }
}

/// D1 is SQLite behind a network hop; in the tests it is the same
/// in-memory database answered at once.
impl AsyncConnection for Memory {
    async fn exec(&self, sql: &str, params: Vec<Value>) -> anyhow::Result<Vec<Row>> {
        Connection::exec(self, sql, params)
    }
}

/// Runs a storage future to completion. The object backends answer with
/// ready futures, so this never parks.
pub fn ready<F: Future>(future: F) -> F::Output {
    futures::executor::block_on(future)
}

/// A composite signing key derived from `seed`, the same for every call
/// with one seed.
pub fn test_signing_key(seed: u8) -> CompositeKey {
    CompositeKey {
        ml_dsa: MlDsaKey::from_seed(&[seed; 32]),
        ecdsa: EcdsaKey::from_scalar(&[seed.max(1); 48])
            .unwrap_or_else(|_| unreachable!("a repeated byte scalar is below the order")),
    }
}

/// The public key of [`test_signing_key`].
pub fn test_key(seed: u8) -> PublicKey {
    test_signing_key(seed).public_key()
}

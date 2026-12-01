// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The connections over workerd: a Durable Object's SQLite database and
//! D1.

use std::cell::RefCell;
use std::sync::Arc;

use anyhow::{anyhow, bail};
use js_sys::{Array, Function, Reflect};
use pasejo_server_core::storage::StorageError;
use wasm_bindgen::closure::ScopedClosure;
use wasm_bindgen::{JsCast, JsValue};
use worker::{D1Database, SqlStorage, SqlStorageValue, Storage};

use crate::sql::{AsyncConnection, Connection, Row, Value};

fn js_error(error: impl std::fmt::Display) -> anyhow::Error {
    anyhow!("{error}")
}

fn binding(value: Value) -> anyhow::Result<SqlStorageValue> {
    Ok(match value {
        Value::Null => SqlStorageValue::Null,
        Value::Integer(value) => SqlStorageValue::try_from_i64(value).map_err(js_error)?,
        Value::Text(text) => SqlStorageValue::String(text),
        Value::Blob(bytes) => SqlStorageValue::Blob(bytes),
    })
}

fn value(value: SqlStorageValue) -> anyhow::Result<Value> {
    Ok(match value {
        SqlStorageValue::Null => Value::Null,
        SqlStorageValue::Boolean(flag) => Value::Integer(i64::from(flag)),
        SqlStorageValue::Integer(value) => Value::Integer(value),
        SqlStorageValue::Float(value) => bail!("real value {value}"),
        SqlStorageValue::String(text) => Value::Text(text),
        SqlStorageValue::Blob(bytes) => Value::Blob(bytes),
    })
}

/// A Durable Object's SQLite database, `ctx.storage.sql`.
pub struct ObjectSql {
    sql: SqlStorage,
    /// `ctx.storage`, whose `transactionSync` makes a transaction.
    storage: JsValue,
}

impl ObjectSql {
    pub fn new(storage: &Storage) -> Self {
        Self {
            sql: storage.sql(),
            storage: AsRef::<JsValue>::as_ref(storage.as_raw()).clone(),
        }
    }
}

impl Connection for ObjectSql {
    fn exec(&self, sql: &str, params: Vec<Value>) -> anyhow::Result<Vec<Row>> {
        let bindings = params
            .into_iter()
            .map(binding)
            .collect::<anyhow::Result<Vec<_>>>()?;
        let cursor = self.sql.exec(sql, bindings).map_err(js_error)?;
        let columns: Arc<[String]> = cursor.column_names().into();
        cursor
            .raw()
            .map(|raw| {
                let values = raw
                    .map_err(js_error)?
                    .into_iter()
                    .map(value)
                    .collect::<anyhow::Result<_>>()?;
                Ok(Row::new(Arc::clone(&columns), values))
            })
            .collect()
    }

    /// Runs `body` inside `ctx.storage.transactionSync`, which rolls back
    /// when its callback throws. The callback throws when `body` answers
    /// `Err`, and the error itself is handed back past JavaScript.
    fn transaction<T, E>(&self, body: impl FnOnce() -> Result<T, E>) -> Result<T, E>
    where
        E: From<StorageError>,
    {
        let failure = |error: anyhow::Error| E::from(StorageError::from(error));
        let body = RefCell::new(Some(body));
        let outcome = RefCell::new(None);
        let mut callback = || -> Result<JsValue, JsValue> {
            let Some(body) = body.borrow_mut().take() else {
                return Err(JsValue::from_str("transaction callback ran twice"));
            };
            let result = body();
            let failed = result.is_err();
            *outcome.borrow_mut() = Some(result);
            if failed {
                Err(JsValue::from_str("rolled back"))
            } else {
                Ok(JsValue::UNDEFINED)
            }
        };
        let called = {
            let closure =
                ScopedClosure::<dyn FnMut() -> Result<JsValue, JsValue>>::borrow_mut_aborting(
                    &mut callback,
                );
            Reflect::get(&self.storage, &JsValue::from_str("transactionSync"))
                .and_then(|function| function.dyn_into::<Function>().map_err(JsValue::from))
                .and_then(|function| {
                    Reflect::apply(&function, &self.storage, &Array::of1(closure.as_js_value()))
                })
        };
        match (outcome.into_inner(), called) {
            (Some(result), _) => result,
            (None, Err(error)) => Err(failure(anyhow!("transactionSync failed: {error:?}"))),
            (None, Ok(_)) => Err(failure(anyhow!("transactionSync did not run its callback"))),
        }
    }
}

/// A D1 database. It answers text, integers and nulls.
#[expect(
    dead_code,
    reason = "the front Worker's handlers that open the directory do not run yet"
)]
pub struct D1(pub D1Database);

impl AsyncConnection for D1 {
    async fn exec(&self, sql: &str, params: Vec<Value>) -> anyhow::Result<Vec<Row>> {
        let bindings = params
            .into_iter()
            .map(|param| binding(param).map(JsValue::from))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let statement = self.0.prepare(sql).bind(&bindings).map_err(js_error)?;
        let (columns, rows) = statement
            .raw_with_column_names::<serde_json::Value>()
            .await
            .map_err(js_error)?;
        let columns: Arc<[String]> = columns.into();
        rows.into_iter()
            .map(|row| {
                let values = row
                    .into_iter()
                    .map(|cell| match cell {
                        serde_json::Value::Null => Ok(Value::Null),
                        serde_json::Value::Bool(flag) => Ok(Value::Integer(i64::from(flag))),
                        serde_json::Value::Number(number) => number
                            .as_i64()
                            .map(Value::Integer)
                            .ok_or_else(|| anyhow!("real value {number}")),
                        serde_json::Value::String(text) => Ok(Value::Text(text)),
                        // The directory stores no blobs, whose shape in D1's raw
                        // results this adapter does not read.
                        other => Err(anyhow!("unexpected value {other}")),
                    })
                    .collect::<anyhow::Result<_>>()?;
                Ok(Row::new(Arc::clone(&columns), values))
            })
            .collect()
    }
}

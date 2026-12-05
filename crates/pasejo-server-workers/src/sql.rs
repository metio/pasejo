// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The SQLite connection the object backends run over.
//!
//! A Durable Object's SQL API is synchronous, so a [`Connection`] answers
//! every statement without an `await`. The storage traits are `async`, and
//! their implementations here never await anything but ready values: a
//! request runs from its first statement to its last without yielding,
//! which keeps the object's input gate closed and makes check-then-write
//! sequences race-free inside one object.
//!
//! Statements are written with `$n` placeholders, as the sqlx backend
//! writes them, and [`Database::query`] binds them positionally, so a
//! connection only ever sees plain `?` placeholders. Statements learn what
//! they changed through `RETURNING`, never through change counts, whose
//! meaning differs between SQLite builds.

use std::str::FromStr;
use std::sync::Arc;

use anyhow::{Context, anyhow, bail};
use pasejo_protocol::Id;
use pasejo_protocol::composite;
use pasejo_protocol::envelope::PublicKey;
use pasejo_server_core::storage::StorageError;
use serde::de::DeserializeOwned;

/// A value bound to a statement or read from a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Integer(i64),
    Text(String),
    Blob(Vec<u8>),
}

impl From<i64> for Value {
    fn from(value: i64) -> Self {
        Self::Integer(value)
    }
}

/// Unsigned values are sequence numbers, versions and times, which stay
/// below 2^53, the largest integer JavaScript represents exactly. A larger
/// one saturates and is refused by the connection.
impl From<u64> for Value {
    fn from(value: u64) -> Self {
        Self::Integer(i64::try_from(value).unwrap_or(i64::MAX))
    }
}

impl From<bool> for Value {
    fn from(value: bool) -> Self {
        Self::Integer(i64::from(value))
    }
}

impl From<&str> for Value {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

impl From<String> for Value {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&[u8]> for Value {
    fn from(value: &[u8]) -> Self {
        Self::Blob(value.to_vec())
    }
}

impl From<Vec<u8>> for Value {
    fn from(value: Vec<u8>) -> Self {
        Self::Blob(value)
    }
}

impl From<Id> for Value {
    fn from(value: Id) -> Self {
        Self::Text(value.to_string())
    }
}

impl<T: Into<Self>> From<Option<T>> for Value {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::Null, Into::into)
    }
}

/// One row of a result, with its column names.
#[derive(Debug, Clone)]
pub struct Row {
    columns: Arc<[String]>,
    values: Vec<Value>,
}

impl Row {
    /// A row of `values` under `columns`, in the same order.
    #[must_use]
    pub const fn new(columns: Arc<[String]>, values: Vec<Value>) -> Self {
        Self { columns, values }
    }

    /// The row's column names, in the order of its values.
    #[must_use]
    pub fn columns(&self) -> &[String] {
        &self.columns
    }

    /// The row's values, in the order of its columns.
    #[must_use]
    pub fn values(&self) -> &[Value] {
        &self.values
    }

    fn value(&self, column: &str) -> anyhow::Result<&Value> {
        self.columns
            .iter()
            .position(|name| name == column)
            .and_then(|index| self.values.get(index))
            .ok_or_else(|| anyhow!("no column {column}"))
    }

    pub fn optional_text(&self, column: &str) -> anyhow::Result<Option<String>> {
        match self.value(column)? {
            Value::Null => Ok(None),
            Value::Text(text) => Ok(Some(text.clone())),
            other => bail!("{column} is not text: {other:?}"),
        }
    }

    pub fn text(&self, column: &str) -> anyhow::Result<String> {
        self.optional_text(column)?
            .ok_or_else(|| anyhow!("{column} is null"))
    }

    pub fn optional_int(&self, column: &str) -> anyhow::Result<Option<i64>> {
        match self.value(column)? {
            Value::Null => Ok(None),
            Value::Integer(value) => Ok(Some(*value)),
            other => bail!("{column} is not an integer: {other:?}"),
        }
    }

    /// A non-negative integer; a negative one reads as zero.
    pub fn optional_uint(&self, column: &str) -> anyhow::Result<Option<u64>> {
        Ok(self
            .optional_int(column)?
            .map(|value| u64::try_from(value).unwrap_or(0)))
    }

    pub fn uint(&self, column: &str) -> anyhow::Result<u64> {
        self.optional_uint(column)?
            .ok_or_else(|| anyhow!("{column} is null"))
    }

    /// An integer column holding a flag.
    pub fn flag(&self, column: &str) -> anyhow::Result<bool> {
        Ok(self.uint(column)? != 0)
    }

    pub fn optional_blob(&self, column: &str) -> anyhow::Result<Option<Vec<u8>>> {
        match self.value(column)? {
            Value::Null => Ok(None),
            Value::Blob(bytes) => Ok(Some(bytes.clone())),
            other => bail!("{column} is not a blob: {other:?}"),
        }
    }

    pub fn blob(&self, column: &str) -> anyhow::Result<Vec<u8>> {
        self.optional_blob(column)?
            .ok_or_else(|| anyhow!("{column} is null"))
    }

    pub fn bytes32(&self, column: &str) -> anyhow::Result<[u8; 32]> {
        self.blob(column)?
            .try_into()
            .map_err(|_| anyhow!("{column} is not 32 bytes"))
    }

    /// A blob column holding a device or session signing key as its
    /// composite public key bytes.
    pub fn signing_key(&self, column: &str) -> anyhow::Result<PublicKey> {
        PublicKey::from_parts(composite::ALGORITHM, &self.blob(column)?)
            .map_err(|_| anyhow!("{column} is not a signing key"))
    }

    pub fn optional_id(&self, column: &str) -> anyhow::Result<Option<Id>> {
        self.optional_text(column)?
            .map(|text| {
                Id::from_str(&text).map_err(|_| anyhow!("malformed identifier in {column}"))
            })
            .transpose()
    }

    pub fn id(&self, column: &str) -> anyhow::Result<Id> {
        self.optional_id(column)?
            .ok_or_else(|| anyhow!("{column} is null"))
    }

    /// A text column holding JSON.
    pub fn json<T: DeserializeOwned>(&self, column: &str) -> anyhow::Result<T> {
        serde_json::from_str(&self.text(column)?).with_context(|| format!("malformed {column}"))
    }
}

/// A synchronous SQLite connection: a Durable Object's `ctx.storage.sql`,
/// or an in-process database in tests.
pub trait Connection {
    /// Runs one statement with `?` placeholders bound to `params` in order,
    /// and answers its rows.
    fn exec(&self, sql: &str, params: Vec<Value>) -> anyhow::Result<Vec<Row>>;

    /// Runs `body` as one transaction: every statement it ran is kept when
    /// it answers `Ok` and rolled back when it answers `Err`.
    fn transaction<T, E>(&self, body: impl FnOnce() -> Result<T, E>) -> Result<T, E>
    where
        E: From<StorageError>;
}

/// An asynchronous SQLite connection: a D1 database, whose statements
/// leave the Worker.
#[allow(async_fn_in_trait)]
pub trait AsyncConnection {
    /// Runs one statement with `?` placeholders bound to `params` in order,
    /// and answers its rows.
    async fn exec(&self, sql: &str, params: Vec<Value>) -> anyhow::Result<Vec<Row>>;
}

/// Runs a statement written with `$n` placeholders on an asynchronous
/// connection.
pub async fn query_async<C: AsyncConnection>(
    connection: &C,
    sql: &str,
    params: &[Value],
) -> anyhow::Result<Vec<Row>> {
    let (sql, params) = positional(sql, params)?;
    connection
        .exec(&sql, params)
        .await
        .with_context(|| format!("statement failed: {sql}"))
}

/// Rewrites `$n` placeholders to `?` and orders `params` the way the
/// placeholders occur, repeating a parameter that occurs twice.
pub fn positional(sql: &str, params: &[Value]) -> anyhow::Result<(String, Vec<Value>)> {
    let mut rewritten = String::with_capacity(sql.len());
    let mut ordered = Vec::with_capacity(params.len());
    let mut characters = sql.chars().peekable();
    let mut quoted = false;
    while let Some(character) = characters.next() {
        if character == '\'' {
            quoted = !quoted;
        }
        if character == '$' && !quoted && characters.peek().is_some_and(char::is_ascii_digit) {
            let mut number = String::new();
            while let Some(digit) = characters.next_if(char::is_ascii_digit) {
                number.push(digit);
            }
            let index: usize = number.parse()?;
            let param = index
                .checked_sub(1)
                .and_then(|index| params.get(index))
                .ok_or_else(|| anyhow!("no parameter ${index} for: {sql}"))?;
            ordered.push(param.clone());
            rewritten.push('?');
        } else {
            rewritten.push(character);
        }
    }
    Ok((rewritten, ordered))
}

/// The storage of one object over its SQLite connection.
#[derive(Debug, Clone)]
pub struct Database<C> {
    connection: C,
}

impl<C: Connection> Database<C> {
    /// The storage over `connection`, whose schema [`crate::schema`]
    /// applied.
    pub const fn new(connection: C) -> Self {
        Self { connection }
    }

    pub const fn connection(&self) -> &C {
        &self.connection
    }

    /// Runs a statement written with `$n` placeholders.
    pub fn query(&self, sql: &str, params: &[Value]) -> anyhow::Result<Vec<Row>> {
        let (sql, params) = positional(sql, params)?;
        self.connection
            .exec(&sql, params)
            .with_context(|| format!("statement failed: {sql}"))
    }

    /// The first row of a statement, if it answered any.
    pub fn optional(&self, sql: &str, params: &[Value]) -> anyhow::Result<Option<Row>> {
        Ok(self.query(sql, params)?.into_iter().next())
    }

    /// The first row of a statement, which must answer one.
    pub fn one(&self, sql: &str, params: &[Value]) -> anyhow::Result<Row> {
        self.optional(sql, params)?
            .ok_or_else(|| anyhow!("no row for: {sql}"))
    }

    /// Runs a statement and drops its rows.
    pub fn run(&self, sql: &str, params: &[Value]) -> anyhow::Result<()> {
        self.query(sql, params).map(drop)
    }

    /// Whether a statement answered a row.
    pub fn exists(&self, sql: &str, params: &[Value]) -> anyhow::Result<bool> {
        Ok(self.optional(sql, params)?.is_some())
    }

    /// Runs `body` as one transaction of the connection.
    pub fn transaction<T, E>(&self, body: impl FnOnce() -> Result<T, E>) -> Result<T, E>
    where
        E: From<StorageError>,
    {
        self.connection.transaction(body)
    }
}

/// Binds statement parameters: `params![a, b]` is `&[Value::from(a),
/// Value::from(b)]`.
#[macro_export]
macro_rules! params {
    ($($value:expr),* $(,)?) => {
        &[$($crate::sql::Value::from($value)),*]
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_bind_in_the_order_they_occur() {
        let (sql, params) = positional(
            "UPDATE t SET a = $2 WHERE b = $1 AND c = $2 AND d = '$1'",
            &[Value::from(1_i64), Value::from("x")],
        )
        .unwrap();
        assert_eq!(sql, "UPDATE t SET a = ? WHERE b = ? AND c = ? AND d = '$1'");
        assert_eq!(
            params,
            vec![Value::from("x"), Value::from(1_i64), Value::from("x")]
        );
    }

    #[test]
    fn a_missing_parameter_is_refused() {
        assert!(positional("SELECT $2", &[Value::Null]).is_err());
        assert!(positional("SELECT $0", &[Value::Null]).is_err());
    }

    #[test]
    fn rows_read_their_columns_by_name_and_type() {
        let row = Row::new(
            vec![
                "n".to_owned(),
                "t".to_owned(),
                "b".to_owned(),
                "z".to_owned(),
            ]
            .into(),
            vec![
                Value::Integer(-3),
                Value::Text("x".to_owned()),
                Value::Blob(vec![1; 32]),
                Value::Null,
            ],
        );
        assert_eq!(row.uint("n").unwrap(), 0);
        assert_eq!(row.text("t").unwrap(), "x");
        assert_eq!(row.bytes32("b").unwrap(), [1; 32]);
        assert_eq!(row.optional_text("z").unwrap(), None);
        assert!(row.text("z").is_err());
        assert!(row.text("n").is_err());
        assert!(row.uint("missing").is_err());
        assert!(row.id("t").is_err());
    }
}

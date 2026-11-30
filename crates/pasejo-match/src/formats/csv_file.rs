// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What the CSV readers in [`crate::formats`] share: the error type, finding
//! columns by header name, and reading rows with the line each starts on.

/// Why a CSV file cannot be read.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The file is not CSV, or not UTF-8; carries the parser's message.
    Unreadable(String),
    /// A required column is missing from the header.
    MissingColumn(&'static str),
    /// A required column appears more than once in the header.
    DuplicateColumn(&'static str),
}

/// The header of a file, with names trimmed and lowercased.
pub struct Header(Vec<String>);

impl Header {
    /// The index of the one column named any of `names` (lowercase).
    ///
    /// # Errors
    ///
    /// [`Error::DuplicateColumn`], labelled `label`, when several columns
    /// carry one of the names.
    pub fn optional(&self, names: &[&str], label: &'static str) -> Result<Option<usize>, Error> {
        let mut found = None;
        for (index, name) in self.0.iter().enumerate() {
            if names.contains(&name.as_str()) && found.replace(index).is_some() {
                return Err(Error::DuplicateColumn(label));
            }
        }
        Ok(found)
    }

    /// Like [`Header::optional`], for a column the file must have.
    ///
    /// # Errors
    ///
    /// [`Error::MissingColumn`] or [`Error::DuplicateColumn`], labelled
    /// `label`.
    pub fn required(&self, names: &[&str], label: &'static str) -> Result<usize, Error> {
        self.optional(names, label)?
            .ok_or(Error::MissingColumn(label))
    }

    /// The names of the columns, trimmed and lowercased, in file order.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.0
    }
}

/// The value of column `index` in `record`, or an empty string when the
/// record is shorter or there is no such column.
#[must_use]
pub fn field(record: &csv::StringRecord, index: Option<usize>) -> String {
    index
        .and_then(|index| record.get(index))
        .unwrap_or_default()
        .to_owned()
}

/// The line on which a record starts. On CRLF line endings the csv crate
/// places a record's start before the `\n` that ends the previous line,
/// and its line count stays one behind; lines are therefore counted from the
/// byte offset, past any line terminators at it.
fn line_at(csv: &[u8], position: Option<&csv::Position>) -> u64 {
    let mut offset = position.map_or(0, |position| {
        usize::try_from(position.byte()).unwrap_or(usize::MAX)
    });
    while matches!(csv.get(offset), Some(b'\r' | b'\n')) {
        offset += 1;
    }
    let before = csv.get(..offset).unwrap_or(csv);
    before.split(|byte| *byte == b'\n').count() as u64
}

/// Reads `csv` row by row.
///
/// `columns` sees the header once, then `row` is called with each record
/// and the line it starts on, the header being line 1; the rows for which it
/// returns a value are returned. Rows shorter than the header read as empty
/// in the missing columns, and a byte order mark before the header is
/// skipped.
///
/// # Errors
///
/// [`Error::Unreadable`] when the file is not UTF-8 CSV, and whatever
/// `columns` returns.
pub fn read<C, T>(
    csv: &[u8],
    columns: impl FnOnce(&Header) -> Result<C, Error>,
    mut row: impl FnMut(&C, u64, &csv::StringRecord) -> Option<T>,
) -> Result<Vec<T>, Error> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(csv);
    let header = Header(
        reader
            .headers()
            .map_err(|error| Error::Unreadable(error.to_string()))?
            .iter()
            .map(|name| name.trim().to_ascii_lowercase())
            .collect(),
    );
    let columns = columns(&header)?;

    let mut rows = vec![];
    // One reused record, so the parser keeps a single buffer of row data.
    // Neither it nor the reader's own buffer can be scrubbed: the csv crate
    // gives no access to them, so their last contents stay in freed memory.
    let mut record = csv::StringRecord::new();
    loop {
        match reader.read_record(&mut record) {
            Ok(true) => {}
            Ok(false) => break,
            Err(error) => return Err(Error::Unreadable(error.to_string())),
        }
        let line = line_at(csv, record.position());
        if let Some(value) = row(&columns, line, &record) {
            rows.push(value);
        }
    }
    Ok(rows)
}

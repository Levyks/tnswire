//! Encoded result rows, packed for a fetch.

/// Rows of encoded column values. A cell is SQL NULL or the wire bytes of one
/// value (without their length prefix). Every cell's bytes share one buffer,
/// so a batch costs a few allocations however many rows it holds, and a
/// backend writes each value straight into it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RowBatch {
    data: Vec<u8>,
    /// Per cell, `None` for NULL or its byte range in `data`.
    cells: Vec<Option<(usize, usize)>>,
    /// Per row, the index in `cells` where it ends.
    row_ends: Vec<usize>,
}

impl RowBatch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Room for `rows` rows of `cells` cells in all and `bytes` of values,
    /// so a batch of that size is built without growing.
    pub fn with_capacity(rows: usize, cells: usize, bytes: usize) -> Self {
        Self {
            data: Vec::with_capacity(bytes),
            cells: Vec::with_capacity(cells),
            row_ends: Vec::with_capacity(rows),
        }
    }

    /// Rows ended so far.
    pub fn len(&self) -> usize {
        self.row_ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.row_ends.is_empty()
    }

    /// The summed [`RowRef::cost`] of the rows.
    pub fn cost(&self) -> usize {
        let ended = self.row_ends.last().copied().unwrap_or(0);
        let bytes: usize = self.cells[..ended]
            .iter()
            .flatten()
            .map(|(start, end)| end - start)
            .sum();
        ended + bytes
    }

    pub fn push_null(&mut self) {
        self.cells.push(None);
    }

    pub fn push_value(&mut self, bytes: &[u8]) {
        let start = self.data.len();
        self.data.extend_from_slice(bytes);
        self.cells.push(Some((start, self.data.len())));
    }

    /// Append a cell made of the bytes `write` appends to the buffer it is
    /// given. When `write` fails nothing is appended.
    pub fn push_with<E>(
        &mut self,
        write: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
    ) -> Result<(), E> {
        let start = self.data.len();
        match write(&mut self.data) {
            Ok(()) => {
                self.cells.push(Some((start, self.data.len())));
                Ok(())
            }
            Err(error) => {
                self.data.truncate(start);
                Err(error)
            }
        }
    }

    /// End the row made of the cells appended since the previous row ended.
    pub fn end_row(&mut self) {
        self.row_ends.push(self.cells.len());
    }

    /// Drop the cells appended since the last ended row.
    pub fn discard_row(&mut self) {
        let start = self.row_ends.last().copied().unwrap_or(0);
        if let Some(first) = self.cells[start..].iter().flatten().next() {
            self.data.truncate(first.0);
        }
        self.cells.truncate(start);
    }

    pub fn row(&self, index: usize) -> RowRef<'_> {
        let start = index.checked_sub(1).map_or(0, |prior| self.row_ends[prior]);
        RowRef {
            data: &self.data,
            cells: &self.cells[start..self.row_ends[index]],
        }
    }

    pub fn rows(&self) -> impl ExactSizeIterator<Item = RowRef<'_>> + '_ {
        (0..self.len()).map(|index| self.row(index))
    }

    /// Append a row of another batch.
    pub fn push_row(&mut self, row: RowRef<'_>) {
        for cell in row.iter() {
            match cell {
                Some(bytes) => self.push_value(bytes),
                None => self.push_null(),
            }
        }
        self.end_row();
    }
}

impl From<Vec<Vec<Option<Vec<u8>>>>> for RowBatch {
    fn from(rows: Vec<Vec<Option<Vec<u8>>>>) -> Self {
        let mut batch = Self::new();
        for row in rows {
            for cell in row {
                match cell {
                    Some(bytes) => batch.push_value(&bytes),
                    None => batch.push_null(),
                }
            }
            batch.end_row();
        }
        batch
    }
}

/// One row of a [`RowBatch`].
#[derive(Debug, Clone, Copy)]
pub struct RowRef<'a> {
    data: &'a [u8],
    cells: &'a [Option<(usize, usize)>],
}

impl<'a> RowRef<'a> {
    pub fn len(&self) -> usize {
        self.cells.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cells.is_empty()
    }

    /// The bytes of a column, `None` for NULL or a column past the row's end.
    pub fn get(&self, column: usize) -> Option<&'a [u8]> {
        let data = self.data;
        self.cells
            .get(column)
            .copied()
            .flatten()
            .map(|(start, end)| &data[start..end])
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = Option<&'a [u8]>> + 'a {
        let data = self.data;
        self.cells
            .iter()
            .map(move |cell| cell.map(|(start, end)| &data[start..end]))
    }

    /// The encoded size the pending-output budget counts: one length byte
    /// per cell and the cell's bytes.
    pub fn cost(&self) -> usize {
        self.cells
            .iter()
            .map(|cell| cell.map_or(1, |(start, end)| end - start + 1))
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_keep_their_cells_and_nulls() {
        let mut batch = RowBatch::new();
        batch.push_value(b"ab");
        batch.push_null();
        batch.end_row();
        batch
            .push_with(|out| {
                out.extend_from_slice(b"xyz");
                Ok::<_, ()>(())
            })
            .unwrap();
        batch.end_row();
        batch.end_row();
        assert_eq!(batch.len(), 3);
        let first = batch.row(0);
        assert_eq!(first.len(), 2);
        assert_eq!(first.get(0), Some(&b"ab"[..]));
        assert_eq!(first.get(1), None);
        assert_eq!(first.get(7), None);
        assert_eq!(first.cost(), 4);
        // Two cells of the first row, one of the second, none of the third.
        assert_eq!(batch.cost(), 8);
        assert_eq!(batch.row(1).iter().collect::<Vec<_>>(), [Some(&b"xyz"[..])]);
        assert!(batch.row(2).is_empty());
        let copied: RowBatch = vec![
            vec![Some(b"ab".to_vec()), None],
            vec![Some(b"xyz".to_vec())],
            vec![],
        ]
        .into();
        assert_eq!(copied, batch);
    }

    #[test]
    fn failed_and_discarded_cells_leave_no_bytes() {
        let mut batch = RowBatch::new();
        batch.push_value(b"kept");
        batch.end_row();
        let failed = batch.push_with(|out| {
            out.extend_from_slice(b"partial");
            Err("no")
        });
        assert_eq!(failed, Err("no"));
        batch.push_value(b"abandoned");
        batch.push_null();
        batch.discard_row();
        batch.push_value(b"next");
        batch.end_row();
        let mut expected = RowBatch::new();
        expected.push_value(b"kept");
        expected.end_row();
        expected.push_value(b"next");
        expected.end_row();
        assert_eq!(batch, expected);
        let mut copy = RowBatch::new();
        for row in batch.rows() {
            copy.push_row(row);
        }
        assert_eq!(copy, expected);
    }
}

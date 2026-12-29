use crate::{
    Credential, Error, Overwrite, Result,
    format::{FileInfo, Header, SEALED_CHUNK_LEN, TAG_LEN, read_chunk},
    output::{Access, publish, refuse_same_file},
};
use aead_stream::DecryptorBE32;
use std::{
    fs::File,
    io::{BufReader, Read, Write},
    path::Path,
};
use zeroize::Zeroizing;

/// Decrypts `input` to `output`. The output only appears once the entire file
/// has been authenticated. Returns the authenticated header.
pub fn decrypt_file(
    input: &Path,
    output: &Path,
    credential: Credential<'_>,
    overwrite: Overwrite,
) -> Result<Header> {
    refuse_same_file(input, output)?;
    let reader = File::open(input)?;
    publish(output, overwrite, Access::Plaintext, |out| {
        decrypt_stream(reader, out, credential)
    })
}

/// Decrypts from a reader to a writer.
///
/// Each chunk is authenticated before it is written, but whether the stream is
/// *complete* is only known at the end. **If this returns an error, everything
/// already written must be discarded.** Prefer [`decrypt_file`], which takes
/// care of that.
pub fn decrypt_stream(
    reader: impl Read,
    mut writer: impl Write,
    credential: Credential<'_>,
) -> Result<Header> {
    let mut reader = BufReader::new(reader);
    let (header, mac) = Header::read(&mut reader)?;
    let keys = header.derive_keys(credential, Some(&mac))?;

    let mut stream = DecryptorBE32::from_stream_primitive(keys.stream);
    let mut current = Zeroizing::new(Vec::with_capacity(SEALED_CHUNK_LEN));
    let mut next = Zeroizing::new(Vec::with_capacity(SEALED_CHUNK_LEN));
    let mut chunk = 0u32;

    read_chunk(&mut reader, &mut current, SEALED_CHUNK_LEN)?;
    loop {
        next.clear();
        if current.len() == SEALED_CHUNK_LEN {
            read_chunk(&mut reader, &mut next, SEALED_CHUNK_LEN)?;
        }
        if next.is_empty() {
            stream
                .decrypt_last_in_place(&keys.aad, &mut *current)
                .map_err(|_| Error::Corrupt { chunk })?;
            // An empty final chunk is only canonical for an empty file.
            if current.is_empty() && chunk > 0 {
                return Err(Error::Corrupt { chunk });
            }
            writer.write_all(&current)?;
            writer.flush()?;
            return Ok(header);
        }
        stream
            .decrypt_next_in_place(&keys.aad, &mut *current)
            .map_err(|_| Error::Corrupt { chunk })?;
        writer.write_all(&current)?;
        std::mem::swap(&mut current, &mut next);
        chunk = chunk.checked_add(1).ok_or(Error::TooLarge)?;
    }
}

/// Reads the visible header of an encrypted file without decrypting it.
/// Nothing returned is authenticated.
pub fn inspect_file(input: &Path) -> Result<FileInfo> {
    let file = File::open(input)?;
    let len = file.metadata()?.len();
    let (header, _) = Header::read(&mut BufReader::new(file))?;
    let body = len.saturating_sub(header.encoded_len() as u64);
    let chunks = body.div_ceil(SEALED_CHUNK_LEN as u64);
    let plaintext_len = body
        .checked_sub(chunks * TAG_LEN as u64)
        .filter(|_| chunks > 0)
        .ok_or(Error::Corrupt { chunk: 0 })?;
    Ok(FileInfo {
        header,
        chunks,
        plaintext_len,
    })
}

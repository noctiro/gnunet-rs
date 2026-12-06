//! Native basename suggestions for entries without an original filename.
use crate::{Error, Result, output::MAX_OUTPUT_PATH_UNITS};
use gnunet_fs::{
    Uri,
    directory::{self as dir, walk::Kind},
    metadata::{Format, Item, Metadata},
};
use std::collections::HashSet;

// Reference fs_misc.c selects the first available type in this order. Use
// libextractor wire identifiers, independent of the metadata extractor build.
const BASE_TYPES: [u32; 16] = [
    4,   // title
    5,   // book title
    162, // original title
    69,  // package name
    29,  // URL
    30,  // URI
    46,  // description
    31,  // ISRC
    8,   // journal name
    13,  // author name
    52,  // subject
    129, // album
    130, // artist
    49,  // keywords
    3,   // comment
    45,  // unknown
];
const MIME_TYPE: u32 = 1;
// The reference removes this many bytes from the canonical URI of any kind.
const URI_HEADER_BYTES: usize = b"gnunet://fs/chk/".len();

pub(super) struct Suggestion {
    pub(super) name: Vec<u8>,
    pub(super) kind: Kind,
}

pub(super) fn suggest(metadata: Metadata<'_>, uri: Uri<'_>, budget: usize) -> Result<Suggestion> {
    let mut mime: Option<Item<'_>> = None;
    let mut base: Option<(usize, Item<'_>)> = None;
    let mut binary = HashSet::new();
    for item in metadata.items() {
        if item.kind == MIME_TYPE {
            if mime.is_none_or(|selected| item.data.len() > selected.data.len())
                && is_candidate(item, &mut binary)?
            {
                mime = Some(item);
            }
        } else if let Some(rank) = BASE_TYPES.iter().position(|&kind| kind == item.kind)
            && base.is_none_or(|(best, selected)| {
                rank < best || rank == best && item.data.len() > selected.data.len()
            })
            && is_candidate(item, &mut binary)?
        {
            base = Some((rank, item));
        }
    }
    let mime = mime.and_then(Item::text);
    let kind = if mime.is_some_and(|value| value.eq_ignore_ascii_case(dir::MIME)) {
        Kind::Directory
    } else {
        Kind::File
    };
    let suffix = mime.and_then(extension);
    let base = base.and_then(|(_, item)| item.text());
    let prefix_uri = match (base, suffix) {
        (None, None) => true,
        (base, suffix) => {
            base.and_then(|name| name.first())
                .or_else(|| suffix.and_then(|ext| ext.first()))
                == Some(&b'.')
        }
    };
    let base = base.unwrap_or_default();
    let suffix = suffix.unwrap_or_default();
    let (uri_len, body_len) = if prefix_uri {
        let len = uri.encoded_len()?;
        (
            len,
            len.checked_sub(URI_HEADER_BYTES).ok_or(Error::Corrupt)?,
        )
    } else {
        (0, 0)
    };
    let name_len = body_len
        .checked_add(base.len())
        .and_then(|size| size.checked_add(suffix.len()))
        .filter(|&size| size <= budget.min(MAX_OUTPUT_PATH_UNITS))
        .ok_or(Error::Limit)?;
    let mut name = Vec::new();
    name.try_reserve_exact(name_len.max(uri_len))
        .map_err(|_| Error::Limit)?;
    if prefix_uri {
        name.resize(uri_len, 0);
        uri.encode(&mut name)?;
        name.copy_within(URI_HEADER_BYTES.., 0);
        name.truncate(body_len);
    }
    name.extend_from_slice(base);
    name.extend_from_slice(suffix);
    normalize(&mut name);
    Ok(Suggestion { name, kind })
}

fn is_candidate<'a>(item: Item<'a>, binary: &mut HashSet<(u32, &'a [u8])>) -> Result<bool> {
    // Import retains the original format for an exact binary/text duplicate.
    let identity = (item.kind, item.data);
    if item.format == Format::Binary {
        binary.try_reserve(1).map_err(|_| Error::Limit)?;
        binary.insert(identity);
        return Ok(false);
    }
    Ok(!binary.contains(&identity))
}

fn normalize(mut name: &mut [u8]) {
    for byte in &mut *name {
        if *byte == b'\\' {
            *byte = b'/';
        }
    }
    // Process disjoint matches. A replacement cannot introduce a new match.
    while let Some(at) = name.windows(3).position(|part| part == b"../") {
        let replacement = &mut name[at..at + 3];
        replacement.fill(b'_');
        name = &mut name[at + 3..];
    }
}

fn extension(mime: &[u8]) -> Option<&'static [u8]> {
    Some(match mime {
        b"application/bz2" => b".bz2",
        b"application/gnunet-directory" => b".gnd",
        b"application/java" | b"application/x-java-vm" => b".class",
        b"application/msword" => b".doc",
        b"application/nar" => b".nar",
        b"application/narinfo" => b".narinfo",
        b"application/ogg" => b".ogg",
        b"application/pdf" => b".pdf",
        b"application/pgp-keys" => b".key",
        b"application/pgp-signature" => b".pgp",
        b"application/postscript" => b".ps",
        b"application/rar" => b".rar",
        b"application/rtf" | b"text/rtf" => b".rtf",
        b"application/xml" => b".xml",
        b"application/x-debian-package" => b".deb",
        b"application/x-dvi" => b".dvi",
        b"application/x-flac" => b".flac",
        b"application/x-gzip" => b".gz",
        b"application/x-java-archive" => b".jar",
        b"application/x-python-code" => b".pyc",
        b"application/x-redhat-package-manager" | b"application/x-rpm" => b".rpm",
        b"application/x-tar" => b".tar",
        b"application/x-tex-pk" => b".pk",
        b"application/x-texinfo" => b".texinfo",
        b"application/x-xcf" => b".xcf",
        b"application/x-xfig" => b".xfig",
        b"application/zip" => b".zip",
        b"audio/midi" => b".midi",
        b"audio/mpeg" => b".mp3",
        b"audio/real" | b"video/real" => b".rm",
        b"audio/x-wav" => b".wav",
        b"image/gif" => b".gif",
        b"image/jpeg" => b".jpg",
        b"image/pcx" => b".pcx",
        b"image/png" => b".png",
        b"image/tiff" => b".tiff",
        b"image/x-ms-bmp" => b".bmp",
        b"image/x-xpixmap" => b".xpm",
        b"text/css" => b".css",
        b"text/html" => b".html",
        b"text/plain" => b".txt",
        b"text/x-c++hdr" => b".h++",
        b"text/x-c++src" => b".c++",
        b"text/x-chdr" => b".h",
        b"text/x-csrc" => b".c",
        b"text/x-java" => b".java",
        b"text/x-moc" => b".moc",
        b"text/x-pascal" => b".pas",
        b"text/x-perl" => b".pl",
        b"text/x-python" => b".py",
        b"text/x-tex" => b".tex",
        b"video/avi" | b"video/x-msvideo" => b".avi",
        b"video/mpeg" => b".mpeg",
        b"video/quicktime" => b".qt",
        _ => return None,
    })
}

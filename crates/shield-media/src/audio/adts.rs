//! AAC in ADTS frames (`.aac`): ID3 tags around the stream (parsed like
//! MP3's), the frames decoded by Symphonia (see [`super::codec`]). Bytes
//! between or after the frames that no frame covers raise
//! `media.trailing_data` (beyond [`codec::JUNK_TOLERANCE`]), with their
//! readable text extracted.

use super::codec::{self, Container};
use super::format::adts_header;
use super::tags::TagInfo;
use super::{Decoded, Limits};
use crate::deadline::Deadline;
use crate::image::meta::MetaSink;
use crate::{MediaError, MediaKind, Signal};

pub(crate) fn decode(
    b: &[u8],
    limits: &Limits,
    sink: &mut MetaSink,
    signals: &mut Vec<Signal>,
    deadline: Deadline,
) -> Result<Decoded, MediaError> {
    let mut info = TagInfo::default();
    let (start, end) = codec::strip_tags(b, sink, &mut info);
    let stream = &b[start..end];
    // Leading zero padding after the tags is not part of the frames.
    let pad = stream.iter().take(4096).take_while(|&&c| c == 0).count();
    let stream = &stream[pad..];
    let Some((_, header_len)) = adts_header(stream) else {
        return Err(MediaError::decode(
            MediaKind::Audio,
            "ADTS: no frame header",
        ));
    };
    let dm = codec::decode(stream, Container::Adts, limits, deadline)?;
    codec::report(&dm, "ADTS AAC", &info, signals);
    // Packets exclude the frame headers.
    codec::report_media_junk(
        dm.unreferenced(stream.len(), header_len as u64),
        dm.junk_tolerance(),
        "between or after the ADTS frames are not audio",
        &[stream],
        sink,
        signals,
    );
    Ok(dm.decoded)
}

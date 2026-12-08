//! Placeholder: not implemented yet.

use super::{refuse, Ole};
use crate::document::{Ctx, Doc};
use crate::MediaError;

pub(super) fn extract(_cx: &mut Ctx<'_>, _ole: &mut Ole<'_>) -> Result<Doc, MediaError> {
    Err(refuse(
        "application/x-ole-storage",
        "legacy binary Office documents are not supported yet",
    ))
}

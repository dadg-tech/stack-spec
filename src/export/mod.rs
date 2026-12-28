//! External exports: `local-kb` promotion Markdown and self-contained HTML.

pub mod html;
pub mod promote;

pub use html::{escape_html, render_html};
pub use promote::{PromoteExport, promote};

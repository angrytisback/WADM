//! Background job dispatcher and periodic cleanup tasks (e-mail delivery,
//! audit writes, expired-session and pending-deletion sweeps).

pub mod events;
pub mod templates;
pub mod worker;

pub use events::{AppEvent, EventBus};
pub use templates::{MailLocale, MailTemplateEngine, MailTemplateKind, RenderedMail};
pub use worker::{EventWorker, RetentionGcWorker, join_worker};

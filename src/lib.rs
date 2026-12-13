//! PHPHarden: reads PHP's settings files and says what PHP really uses and what to change.
//! Read-only: it never runs PHP and never changes a file.

pub mod audit;
pub mod checks;
pub mod config;
pub mod demo;
pub mod fpm;
pub mod fs;
pub mod ini;
pub mod layout;
pub mod report;
pub mod support;
pub mod userini;

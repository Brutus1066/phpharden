//! PHPHarden: reads PHP's settings files and says what PHP really uses and what to change.
//! Read-only: it never runs PHP and never changes a file.

pub mod audit;
pub mod checks;
pub mod config;
pub mod demo;
pub mod fix;
pub mod fpm;
pub mod fs;
pub mod ini;
pub mod layout;
pub mod owners;
pub mod report;
pub mod support;
pub mod userini;
pub mod webserver;
pub mod why;

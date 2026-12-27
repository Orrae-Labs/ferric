//! HTTP Basic Authentication module for Ferron.
//!
//! Provides the `basic_auth` directive for request-level authentication using
//! hashed passwords (Argon2, PBKDF2, scrypt or bcrypt). Includes built-in
//! brute-force protection that tracks failed attempts per client IP address
//! and locks the address out.

mod brute_force;
mod config;
mod loader;
mod password_hash;
mod stage;
mod validator;

pub use loader::HttpBasicAuthModuleLoader;

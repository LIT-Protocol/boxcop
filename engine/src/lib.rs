//! BoxCop local security engine library.

#![forbid(unsafe_code)]

pub mod classification;
pub mod classifier_usage;
pub mod classify;
pub mod commands;
pub mod containment;
pub mod deployment_metadata;
pub mod desktop;
pub mod engine;
pub mod event_log;
pub mod exposure_advisories;
pub mod feed_advisories;
pub mod fs_util;
pub mod host_agent_verification;
pub mod host_agents;
pub mod http_util;
pub mod inventory_metadata;
pub mod json_util;
pub mod local_inference;
pub mod local_package_policy;
pub mod model_files;
pub mod models;
pub mod november_advisories;
pub mod package_channel;
pub mod package_exceptions;
pub mod package_intelligence;
pub mod package_proxy;
pub mod package_routing;
pub mod package_runtime;
pub mod package_scripts;
pub mod package_service;
pub mod package_transport;
pub mod remaining_advisories;
pub mod remediation_console;
pub mod security_events;
pub mod self_test;
pub mod skill_security;
pub mod software_findings;
pub mod software_inventory;
pub mod software_remediation;
pub mod store;
pub mod supply_chain;
pub mod workflow_context;
pub mod workflow_judgment;

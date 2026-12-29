//! Merges the blocks for the same requests, as Ferron 2 did before it looked for
//! the settings that a block gets from others.

use std::collections::HashSet;
use std::net::IpAddr;

use kdlite::dom::{Document, Node};

use crate::access::{add_used_conditions, first_value, is_location_without_base, text};
use crate::translate::MigrationDiagnostics;

/// Returns one entry for each host in `blocks`. Hosts with the same blocks stay
/// together, separated by commas, apart from `globals` and `*`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn merge(
    blocks: &[(String, Document<'static>)],
    diagnostics: &mut MigrationDiagnostics,
) -> Vec<(String, Vec<Node<'static>>)> {
    // Each host with the indexes of the blocks that name it.
    let mut hosts: Vec<(String, Vec<usize>)> = Vec::new();
    for (index, (names, _)) in blocks.iter().enumerate() {
        for name in names.split(',').map(canonical_host) {
            match hosts.iter_mut().find(|(host, _)| *host == name) {
                Some((_, indexes)) if indexes.last() == Some(&index) => {}
                Some((_, indexes)) => indexes.push(index),
                None => hosts.push((name, vec![index])),
            }
        }
    }
    let is_single = |host: &str| host == "globals" || host == "*" || host.starts_with("*:");
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for (host, indexes) in hosts {
        let same = groups
            .iter_mut()
            .find(|(names, others)| !is_single(&host) && !is_single(names) && *others == indexes);
        if let Some((names, _)) = same {
            names.push(',');
            names.push_str(&host);
        } else {
            groups.push((host, indexes));
        }
    }
    let merge = |(names, indexes): (String, Vec<usize>)| {
        let contents = indexes.iter().filter_map(|&index| blocks.get(index));
        let nodes = contents.flat_map(|(_, content)| content.nodes.iter().cloned());
        (names, merge_scopes(nodes.collect(), diagnostics))
    };
    let mut merged: Vec<_> = groups.into_iter().map(merge).collect();
    copy_conditions(&mut merged, diagnostics);
    merged
}

/// Copies the conditions that a host uses from another host into it. In Ferron 2, a
/// file had one list of conditions. In Ferric 3, a host has its own and those of
/// `globals`.
fn copy_conditions(
    hosts: &mut [(String, Vec<Node<'static>>)],
    diagnostics: &mut MigrationDiagnostics,
) {
    let conditions = |nodes: &[Node<'static>]| {
        let mut found = Vec::new();
        add_conditions(nodes, &mut found);
        found
    };
    let all: Vec<_> = hosts
        .iter()
        .map(|(host, nodes)| (host.clone(), conditions(nodes)))
        .collect();
    let name_of = |node: &Node<'static>| first_value(node).and_then(text);
    let globals = all.iter().filter(|(host, _)| host == "globals");
    let globals: HashSet<_> = globals
        .flat_map(|(_, found)| found)
        .filter_map(name_of)
        .collect();
    for ((host, nodes), (_, own)) in hosts.iter_mut().zip(&all) {
        let own: HashSet<_> = own.iter().filter_map(name_of).collect();
        let mut used = HashSet::new();
        add_used_conditions(nodes, &mut used);
        let mut missing: Vec<_> = used
            .into_iter()
            .filter(|name| !own.contains(name) && !globals.contains(name))
            .collect();
        missing.sort();
        for name in missing {
            let mut found = all
                .iter()
                .flat_map(|(_, found)| found)
                .filter(|condition| name_of(condition).as_ref() == Some(&name));
            let Some(condition) = found.next() else {
                continue;
            };
            if found.any(|other| other != condition) {
                diagnostics.report(&format!(
                    "`{host}` uses the condition `{name}` of other hosts, which define it in \
                     several ways. The first one is used. Review the blocks for this condition."
                ));
            }
            nodes.insert(0, condition.clone());
        }
    }
}

fn add_conditions(nodes: &[Node<'static>], found: &mut Vec<Node<'static>>) {
    for node in nodes {
        if node.name() == "condition" {
            found.push(node.clone());
        } else if let Some(children) = &node.children {
            add_conditions(&children.nodes, found);
        }
    }
}

/// The one way to write the name of a host here: `*` for every host, an IPv6
/// address in brackets, and no `:*`, which means every port.
fn canonical_host(name: &str) -> String {
    let name = name.trim();
    let address = |host: &str| {
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(host);
        host.parse::<IpAddr>()
            .ok()
            .map(|address| address.to_canonical())
    };
    let (host, port) = match name.rsplit_once(':') {
        _ if address(name).is_some() => (name, None),
        Some((host, "*")) => (host, None),
        Some((host, port)) => port
            .parse::<u16>()
            .map_or((name, None), |port| (host, Some(port))),
        None => (name, None),
    };
    let host = match address(host) {
        Some(IpAddr::V6(address)) => format!("[{address}]"),
        Some(IpAddr::V4(address)) => address.to_string(),
        None if host.is_empty() => "*".to_owned(),
        None => host.trim_matches('.').to_owned(),
    };
    port.map_or_else(|| host.clone(), |port| format!("{host}:{port}"))
}

/// Merges the `location`, `if`, `if_not` and `error_config` blocks for the same
/// requests, and those in them.
fn merge_scopes(
    nodes: Vec<Node<'static>>,
    diagnostics: &mut MigrationDiagnostics,
) -> Vec<Node<'static>> {
    let mut merged: Vec<Node<'static>> = Vec::new();
    for node in nodes {
        if node.name() == "condition" {
            let name = first_value(&node).and_then(text);
            let mut others = merged.iter().filter(|other| {
                other.name() == "condition" && first_value(other).and_then(text) == name
            });
            let other = others.next_back();
            if other == Some(&node) {
                continue;
            }
            if let (Some(_), Some(name)) = (other, name) {
                diagnostics.report(&format!(
                    "The condition `{name}` has several definitions for the same host. Ferric 3 uses \
                     one of them for all `if` and `if_not` blocks. Review the access to them, or \
                     give each definition its own name."
                ));
            }
            merged.push(node);
            continue;
        }
        let key = scope_key(&node);
        let same = merged
            .iter_mut()
            .find(|other| key.is_some() && scope_key(other) == key);
        let Some(same) = same else {
            merged.push(node);
            continue;
        };
        if is_location_without_base(&node) {
            same.entries.clone_from(&node.entries);
        }
        if let Some(children) = node.children {
            let all = same.children.get_or_insert_with(Document::default);
            all.nodes.extend(children.nodes);
        }
    }
    for node in merged.iter_mut().filter(|node| scope_key(node).is_some()) {
        if let Some(children) = &mut node.children {
            children.nodes = merge_scopes(std::mem::take(&mut children.nodes), diagnostics);
        }
    }
    merged
}

fn scope_key(node: &Node<'static>) -> Option<(String, String)> {
    let value = match node.name() {
        "location" => path(&first_value(node).and_then(text)?),
        "if" | "if_not" => first_value(node).and_then(text)?,
        "error_config" => format!("{:?}", first_value(node)),
        _ => return None,
    };
    Some((node.name().to_owned(), value))
}

/// The path of a `location` without the slashes that have no effect.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn path(location: &str) -> String {
    let segments = location.split('/').filter(|segment| !segment.is_empty());
    segments.flat_map(|segment| ["/", segment]).collect()
}

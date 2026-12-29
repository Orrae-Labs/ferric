use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use ferric_core::config::ServerConfigurationMatcherExpr;
use ferric_http::HttpContext;

use super::matcher::{CompiledMatcherExpr, evaluate_matcher_conditions};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct ConditionalLookupKey {
    pub exprs: Vec<ServerConfigurationMatcherExpr>,
    pub negated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum HostLookupKey {
    LocationSegment(String),
    Conditional(ConditionalLookupKey),
}

impl HostLookupKey {
    #[inline]
    pub(super) const fn location_segment(&self) -> Option<&str> {
        match self {
            Self::LocationSegment(segment) => Some(segment.as_str()),
            Self::Conditional(_) => None,
        }
    }

    #[inline]
    pub(super) const fn conditional(&self) -> Option<&ConditionalLookupKey> {
        match self {
            Self::Conditional(conditional) => Some(conditional),
            Self::LocationSegment(_) => None,
        }
    }
}

#[derive(Debug)]
pub(super) struct ConditionalMatcher {
    compiled_exprs: Vec<CompiledMatcherExpr>,
    negated: bool,
}

impl ConditionalMatcher {
    #[inline]
    pub(super) fn compile(key: &ConditionalLookupKey) -> Option<Self> {
        let compiled_exprs: Result<Vec<_>, _> = key
            .exprs
            .iter()
            .cloned()
            .map(CompiledMatcherExpr::new)
            .collect();

        // `prepare_host_config` has refused configurations with an invalid
        // regex, so no block is dropped here.
        compiled_exprs.ok().map(|compiled_exprs| Self {
            compiled_exprs,
            negated: key.negated,
        })
    }

    #[inline]
    fn matches(&self, ctx: &HttpContext) -> bool {
        let matched = evaluate_matcher_conditions(&self.compiled_exprs, ctx);
        if self.negated { !matched } else { matched }
    }
}

/// Which `if` and `if_not` blocks a lookup finds.
#[derive(Clone, Copy)]
pub(super) enum Conditions<'a> {
    /// Those whose conditions the request meets.
    MetBy(&'a HttpContext),
    /// None, for what has to be known before conditions can be evaluated.
    NotEvaluated,
}

impl Conditions<'_> {
    fn are_met_by(self, matcher: &ConditionalMatcher) -> bool {
        match self {
            Self::MetBy(ctx) => matcher.matches(ctx),
            Self::NotEvaluated => false,
        }
    }
}

#[derive(Debug)]
struct PredicateChild<T> {
    key: HostLookupKey,
    matcher: ConditionalMatcher,
    node: HostLookupNode<T>,
}

#[derive(Debug)]
struct HostLookupNode<T> {
    value: Option<T>,
    /// Keyed by the first key of each edge.
    children_fixed: BTreeMap<HostLookupKey, FixedChild<T>>,
    children_predicate: Vec<PredicateChild<T>>,
}

#[derive(Debug)]
struct FixedChild<T> {
    /// The keys of the edge after its first one.
    rest: Vec<HostLookupKey>,
    node: HostLookupNode<T>,
}

impl<T> FixedChild<T> {
    /// Shortens the edge to its first `rest_len` keys after the first one, and
    /// moves what followed to a child of the node in between.
    fn split_after(&mut self, rest_len: usize) {
        let mut tail = self.rest.drain(rest_len..);
        let Some(first) = tail.next() else {
            return;
        };
        let rest = tail.collect();
        let node = std::mem::take(&mut self.node);
        self.node.children_fixed.insert(first, Self { rest, node });
    }
}

impl<T> Default for HostLookupNode<T> {
    #[inline]
    fn default() -> Self {
        Self {
            value: None,
            children_fixed: BTreeMap::new(),
            children_predicate: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub(super) struct HostLookupTree<T> {
    root: HostLookupNode<T>,
}

#[derive(Debug)]
pub(super) struct HostLookupMatch<'a, T> {
    pub value: &'a T,
    pub matched_keys: Vec<HostLookupKey>,
    pub consumed_input_len: usize,
}

impl<T> Default for HostLookupTree<T> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<T> HostLookupTree<T> {
    #[inline]
    #[must_use]
    pub(super) fn new() -> Self {
        Self {
            root: HostLookupNode::default(),
        }
    }

    /// Returns the value slot for `key`, creating the nodes on its path. A
    /// conditional key always gets a new node, as the order of the conditions
    /// matters.
    /// Returns `None` if a conditional key in `key` does not compile (an
    /// invalid regex); nodes for the keys before it may already exist then,
    /// with empty values.
    #[inline]
    pub(super) fn insert_node(&mut self, key: Vec<HostLookupKey>) -> Option<&mut Option<T>> {
        let mut current_node = &mut self.root;
        let mut key_iter = key.into_iter();
        let mut key_option = key_iter.next();

        while let Some(key) = key_option.take() {
            if let HostLookupKey::Conditional(conditional) = &key {
                let matcher = ConditionalMatcher::compile(conditional)?;
                current_node.children_predicate.push(PredicateChild {
                    key,
                    matcher,
                    node: HostLookupNode::default(),
                });
                let child = current_node.children_predicate.last_mut()?;

                current_node = &mut child.node;
                key_option = key_iter.next();
                continue;
            }

            let child = match current_node.children_fixed.entry(key) {
                Entry::Vacant(vacant) => {
                    key_option = key_iter.next();
                    let mut rest = Vec::new();
                    while let Some(next_key) = key_option.take_if(|key| key.conditional().is_none())
                    {
                        rest.push(next_key);
                        key_option = key_iter.next();
                    }
                    vacant.insert(FixedChild {
                        rest,
                        node: HostLookupNode::default(),
                    })
                }
                Entry::Occupied(occupied) => {
                    let child = occupied.into_mut();
                    key_option = key_iter.next();
                    let mut shared_len = 0;
                    for edge_key in &child.rest {
                        if key_option.as_ref() != Some(edge_key) {
                            break;
                        }
                        shared_len += 1;
                        key_option = key_iter.next();
                    }
                    child.split_after(shared_len);
                    child
                }
            };
            current_node = &mut child.node;
        }

        Some(&mut current_node.value)
    }

    #[inline]
    pub(super) fn get<'a>(
        &'a self,
        key: &[HostLookupKey],
        conditions: Conditions<'_>,
    ) -> Vec<HostLookupMatch<'a, T>> {
        let mut matches = Vec::new();
        let mut matched_keys = Vec::new();
        Self::collect_matches(
            &self.root,
            key,
            0,
            conditions,
            &mut matched_keys,
            &mut matches,
        );
        matches
    }

    #[inline]
    fn collect_matches<'a>(
        node: &'a HostLookupNode<T>,
        input: &[HostLookupKey],
        index: usize,
        conditions: Conditions<'_>,
        matched_keys: &mut Vec<HostLookupKey>,
        matches: &mut Vec<HostLookupMatch<'a, T>>,
    ) {
        if let Some(value) = node.value.as_ref() {
            matches.push(HostLookupMatch {
                value,
                matched_keys: matched_keys.clone(),
                consumed_input_len: index,
            });
        }

        if let Some((first_key, child)) = Self::find_matching_fixed_child(node, input, index) {
            let edge_len = 1 + child.rest.len();
            matched_keys.push(first_key.clone());
            matched_keys.extend(child.rest.iter().cloned());
            Self::collect_matches(
                &child.node,
                input,
                index + edge_len,
                conditions,
                matched_keys,
                matches,
            );
            matched_keys.truncate(matched_keys.len() - edge_len);
        }

        // Later matches are layered over earlier ones, so conditions outrank
        // locations.
        for child in &node.children_predicate {
            if !conditions.are_met_by(&child.matcher) {
                continue;
            }
            matched_keys.push(child.key.clone());
            Self::collect_matches(&child.node, input, index, conditions, matched_keys, matches);
            matched_keys.pop();
        }
    }

    #[inline]
    fn find_matching_fixed_child<'a>(
        node: &'a HostLookupNode<T>,
        input: &[HostLookupKey],
        index: usize,
    ) -> Option<(&'a HostLookupKey, &'a FixedChild<T>)> {
        let (first, remaining) = input.get(index..)?.split_first()?;
        node.children_fixed
            .get_key_value(first)
            .filter(|(_, child)| remaining.starts_with(&child.rest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn location(path: &str) -> Vec<HostLookupKey> {
        path.chars()
            .map(|segment| HostLookupKey::LocationSegment(segment.to_string()))
            .collect()
    }

    fn matched_values(tree: &HostLookupTree<String>, path: &str) -> Vec<String> {
        let matches = tree.get(&location(path), Conditions::NotEvaluated);
        for found in &matches {
            // Requirement: a match reports the keys on its path and their count.
            assert_eq!(found.matched_keys, location(found.value));
            assert_eq!(found.consumed_input_len, found.value.len());
        }
        matches
            .into_iter()
            .map(|found| found.value.clone())
            .collect()
    }

    // Requirement: a lookup returns the value of every inserted key that is a
    // prefix of the input, shortest first, in whatever order they went in.
    #[test]
    fn lookup_finds_every_inserted_prefix() {
        let paths = ["abcd", "ab", "abce", "axy", "b", "abcdef"];
        for rotation in 0..paths.len() {
            for reversed in [false, true] {
                let mut insertion = paths.to_vec();
                insertion.rotate_left(rotation);
                if reversed {
                    insertion.reverse();
                }
                let mut tree = HostLookupTree::new();
                for path in insertion {
                    let slot = tree.insert_node(location(path)).unwrap();
                    assert_eq!(slot.replace(path.to_string()), None);
                }

                for (input, expected) in [
                    ("abcdefg", vec!["ab", "abcd", "abcdef"]),
                    ("abce", vec!["ab", "abce"]),
                    ("abc", vec!["ab"]),
                    ("axy", vec!["axy"]),
                    ("ax", vec![]),
                    ("b", vec!["b"]),
                    ("c", vec![]),
                    ("", vec![]),
                ] {
                    assert_eq!(matched_values(&tree, input), expected, "{input}");
                }
            }
        }
    }

    #[test]
    fn inserting_a_key_again_returns_its_value() {
        let mut tree = HostLookupTree::new();
        *tree.insert_node(location("abc")).unwrap() = Some(1);
        *tree.insert_node(location("abd")).unwrap() = Some(2);

        assert_eq!(tree.insert_node(location("abc")), Some(&mut Some(1)));
        assert_eq!(tree.insert_node(location("ab")), Some(&mut None));
    }
}

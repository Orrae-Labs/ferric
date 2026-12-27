use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use ferron_core::config::ServerConfigurationMatcherExpr;
use ferron_http::HttpContext;

use super::matcher::{CompiledMatcherExpr, evaluate_matcher_conditions};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct ConditionalLookupKey {
    pub exprs: Vec<ServerConfigurationMatcherExpr>,
    pub negated: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum HostLookupKey {
    IsLoopback,
    IPv4Octet(u8),
    IPv6Octet(u8),
    HostDomainLevel(String),
    HostDomainLevelWildcard,
    HostnameEnd,
    LocationSegment(String),
    Conditional(ConditionalLookupKey),
}

impl HostLookupKey {
    #[inline]
    const fn is_predicate(&self) -> bool {
        match self {
            Self::HostDomainLevelWildcard | Self::Conditional(_) => true,
            Self::IsLoopback
            | Self::IPv4Octet(_)
            | Self::IPv6Octet(_)
            | Self::HostDomainLevel(_)
            | Self::HostnameEnd
            | Self::LocationSegment(_) => false,
        }
    }

    #[inline]
    const fn is_domain_level(&self) -> bool {
        match self {
            Self::HostDomainLevel(_) => true,
            Self::IsLoopback
            | Self::IPv4Octet(_)
            | Self::IPv6Octet(_)
            | Self::HostDomainLevelWildcard
            | Self::HostnameEnd
            | Self::LocationSegment(_)
            | Self::Conditional(_) => false,
        }
    }

    #[inline]
    pub(super) const fn is_hostname_part(&self) -> bool {
        match self {
            Self::HostDomainLevel(_) | Self::HostDomainLevelWildcard | Self::HostnameEnd => true,
            Self::IsLoopback
            | Self::IPv4Octet(_)
            | Self::IPv6Octet(_)
            | Self::LocationSegment(_)
            | Self::Conditional(_) => false,
        }
    }

    /// The location segment, or `None` for the empty one that stands for the
    /// leading slash of a path.
    #[inline]
    pub(super) fn named_location_segment(&self) -> Option<&str> {
        match self {
            Self::LocationSegment(segment) => (!segment.is_empty()).then_some(segment.as_str()),
            Self::IsLoopback
            | Self::IPv4Octet(_)
            | Self::IPv6Octet(_)
            | Self::HostDomainLevel(_)
            | Self::HostDomainLevelWildcard
            | Self::HostnameEnd
            | Self::Conditional(_) => None,
        }
    }

    #[inline]
    pub(super) const fn conditional(&self) -> Option<&ConditionalLookupKey> {
        match self {
            Self::Conditional(conditional) => Some(conditional),
            Self::IsLoopback
            | Self::IPv4Octet(_)
            | Self::IPv6Octet(_)
            | Self::HostDomainLevel(_)
            | Self::HostDomainLevelWildcard
            | Self::HostnameEnd
            | Self::LocationSegment(_) => None,
        }
    }
}

#[derive(Debug)]
pub(in crate::config::resolver) struct ConditionalMatcher {
    compiled_exprs: Vec<CompiledMatcherExpr>,
    negated: bool,
}

impl ConditionalMatcher {
    #[inline]
    fn compile(key: &ConditionalLookupKey) -> Option<Self> {
        let compiled_exprs: Result<Vec<_>, _> = key
            .exprs
            .iter()
            .cloned()
            .map(CompiledMatcherExpr::new)
            .collect();

        // FIXME: an invalid regex drops the whole `if` or `if_not` block without an error or a log.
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

/// When a node tries a predicate child, relative to its fixed child. Later
/// matches are layered over earlier ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PredicateOrder {
    BeforeFixed,
    AfterFixed,
}

#[derive(Debug)]
pub(super) enum PredicateMatcher {
    HostDomainWildcard,
    Conditional(ConditionalMatcher),
}

impl PredicateMatcher {
    #[inline]
    pub(super) fn from_key(key: &HostLookupKey) -> Option<Self> {
        match key {
            HostLookupKey::HostDomainLevelWildcard => Some(Self::HostDomainWildcard),
            HostLookupKey::Conditional(conditional) => {
                ConditionalMatcher::compile(conditional).map(Self::Conditional)
            }
            HostLookupKey::IsLoopback
            | HostLookupKey::IPv4Octet(_)
            | HostLookupKey::IPv6Octet(_)
            | HostLookupKey::HostDomainLevel(_)
            | HostLookupKey::HostnameEnd
            | HostLookupKey::LocationSegment(_) => None,
        }
    }

    #[inline]
    const fn order(&self) -> PredicateOrder {
        match self {
            Self::HostDomainWildcard => PredicateOrder::BeforeFixed,
            Self::Conditional(_) => PredicateOrder::AfterFixed,
        }
    }

    #[inline]
    fn consumed_input_len(
        &self,
        input: &[HostLookupKey],
        index: usize,
        ctx: &HttpContext,
    ) -> Option<usize> {
        match self {
            Self::HostDomainWildcard => {
                let consumed = input
                    .get(index..)?
                    .iter()
                    .take_while(|key| key.is_domain_level())
                    .count();
                (consumed > 0).then_some(consumed)
            }
            Self::Conditional(conditional) => conditional.matches(ctx).then_some(0),
        }
    }
}

#[derive(Debug)]
struct PredicateChild<T> {
    key: HostLookupKey,
    matcher: PredicateMatcher,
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

    /// Returns the value slot for `key`, creating the nodes on its path.
    /// Returns `None` if a conditional key in `key` does not compile (an
    /// invalid regex); nodes for the keys before it may already exist then,
    /// with empty values.
    #[inline]
    pub(super) fn insert_node(&mut self, key: Vec<HostLookupKey>) -> Option<&mut Option<T>> {
        let mut current_node = &mut self.root;
        let mut key_iter = key.into_iter();
        let mut key_option = key_iter.next();

        while let Some(key) = key_option.take() {
            if key.is_predicate() {
                let existing = current_node
                    .children_predicate
                    .iter()
                    .position(|child| child.key == key);
                let child = if let Some(index) = existing {
                    current_node.children_predicate.get_mut(index)
                } else {
                    let matcher = PredicateMatcher::from_key(&key)?;
                    current_node.children_predicate.push(PredicateChild {
                        key,
                        matcher,
                        node: HostLookupNode::default(),
                    });
                    current_node.children_predicate.last_mut()
                }?;

                current_node = &mut child.node;
                key_option = key_iter.next();
                continue;
            }

            let child = match current_node.children_fixed.entry(key) {
                Entry::Vacant(vacant) => {
                    key_option = key_iter.next();
                    let mut rest = Vec::new();
                    while let Some(next_key) = key_option.take_if(|key| !key.is_predicate()) {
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
        ctx: &HttpContext,
    ) -> Vec<HostLookupMatch<'a, T>> {
        let mut matches = Vec::new();
        let mut matched_keys = Vec::new();
        Self::collect_matches(&self.root, key, 0, ctx, &mut matched_keys, &mut matches);
        matches
    }

    #[inline]
    fn collect_matches<'a>(
        node: &'a HostLookupNode<T>,
        input: &[HostLookupKey],
        index: usize,
        ctx: &HttpContext,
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

        Self::collect_predicate_matches(
            node,
            PredicateOrder::BeforeFixed,
            input,
            index,
            ctx,
            matched_keys,
            matches,
        );

        if let Some((first_key, child)) = Self::find_matching_fixed_child(node, input, index) {
            let edge_len = 1 + child.rest.len();
            matched_keys.push(first_key.clone());
            matched_keys.extend(child.rest.iter().cloned());
            Self::collect_matches(
                &child.node,
                input,
                index + edge_len,
                ctx,
                matched_keys,
                matches,
            );
            matched_keys.truncate(matched_keys.len() - edge_len);
        }

        Self::collect_predicate_matches(
            node,
            PredicateOrder::AfterFixed,
            input,
            index,
            ctx,
            matched_keys,
            matches,
        );
    }

    #[inline]
    fn collect_predicate_matches<'a>(
        node: &'a HostLookupNode<T>,
        order: PredicateOrder,
        input: &[HostLookupKey],
        index: usize,
        ctx: &HttpContext,
        matched_keys: &mut Vec<HostLookupKey>,
        matches: &mut Vec<HostLookupMatch<'a, T>>,
    ) {
        for predicate_child in node
            .children_predicate
            .iter()
            .filter(|child| child.matcher.order() == order)
        {
            let Some(consumed) = predicate_child
                .matcher
                .consumed_input_len(input, index, ctx)
            else {
                continue;
            };

            matched_keys.push(predicate_child.key.clone());
            Self::collect_matches(
                &predicate_child.node,
                input,
                index + consumed,
                ctx,
                matched_keys,
                matches,
            );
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
        let matches = tree.get(&location(path), &HttpContext::default());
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

    // Requirement: a wildcard needs at least one domain level and takes all
    // that follow.
    #[test]
    fn wildcard_takes_one_or_more_domain_levels() {
        let level = |name: &str| HostLookupKey::HostDomainLevel(name.to_string());
        let mut tree = HostLookupTree::new();
        *tree
            .insert_node(vec![
                level("com"),
                HostLookupKey::HostDomainLevelWildcard,
                HostLookupKey::HostnameEnd,
            ])
            .unwrap() = Some(());

        for (levels, expected) in [
            (vec!["com"], 0),
            (vec!["com", "a"], 1),
            (vec!["com", "a", "b"], 1),
            (vec!["org", "a"], 0),
        ] {
            let mut input: Vec<_> = levels.iter().copied().map(level).collect();
            input.push(HostLookupKey::HostnameEnd);
            assert_eq!(
                tree.get(&input, &HttpContext::default()).len(),
                expected,
                "{levels:?}"
            );
        }
    }
}

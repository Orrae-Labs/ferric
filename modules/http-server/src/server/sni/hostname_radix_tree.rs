use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

#[derive(Debug)]
struct Node<T> {
    exact_value: Option<T>,
    /// The value for every hostname below this node.
    wildcard_value: Option<T>,
    /// Edges by their first label, so no two edges share a prefix.
    children: BTreeMap<String, Edge<T>>,
}

#[derive(Debug)]
struct Edge<T> {
    /// The labels after the one that is the edge's key in `children`.
    remaining_labels: Vec<String>,
    child: Node<T>,
}

impl<T> Node<T> {
    const fn empty() -> Self {
        Self {
            exact_value: None,
            wildcard_value: None,
            children: BTreeMap::new(),
        }
    }
}

impl<T> Edge<T> {
    /// Ends the edge at a new node after `shared` of the remaining labels.
    /// The rest of the edge moves below that node.
    fn split_at(&mut self, shared: usize) {
        let mut lower_labels = self.remaining_labels.split_off(shared).into_iter();
        if let Some(first_label) = lower_labels.next() {
            let lower_child = std::mem::replace(&mut self.child, Node::empty());
            self.child.children.insert(
                first_label,
                Self {
                    remaining_labels: lower_labels.collect(),
                    child: lower_child,
                },
            );
        }
    }
}

/// A radix tree for hostname lookups, supporting exact matches and wildcard matches
#[derive(Debug)]
pub(in crate::server) struct HostnameRadixTree<T> {
    root: Node<T>,
}

impl<T> Default for HostnameRadixTree<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> HostnameRadixTree<T> {
    /// Creates a new empty hostname radix tree
    #[inline]
    #[must_use]
    pub(in crate::server) const fn new() -> Self {
        Self {
            root: Node::empty(),
        }
    }

    /// Inserts a configuration value into the tree based on the provided key
    #[inline]
    pub(in crate::server) fn insert(&mut self, matcher: &str, value: T) {
        let mut labels: Vec<&str> = Vec::new();
        let mut is_wildcard = false;
        for part in matcher.split('.').rev() {
            if part.is_empty() {
                continue;
            }
            if part == "*" {
                is_wildcard = true;
                continue;
            }
            if is_wildcard {
                is_wildcard = false;
                labels.push("*");
            }
            labels.push(part);
        }

        let mut current_node = &mut self.root;
        let mut remaining = labels.as_slice();
        while let Some((first_label, following)) = remaining.split_first() {
            let edge = match current_node.children.entry((*first_label).to_string()) {
                Entry::Vacant(vacant) => {
                    remaining = &[];
                    vacant.insert(Edge {
                        remaining_labels: following
                            .iter()
                            .map(|label| (*label).to_string())
                            .collect(),
                        child: Node::empty(),
                    })
                }
                Entry::Occupied(occupied) => {
                    let edge = occupied.into_mut();
                    let shared = edge
                        .remaining_labels
                        .iter()
                        .zip(following)
                        .take_while(|(edge_label, label)| edge_label == *label)
                        .count();
                    edge.split_at(shared);
                    remaining = following.get(shared..).unwrap_or_default();
                    edge
                }
            };
            current_node = &mut edge.child;
        }

        if is_wildcard {
            current_node.wildcard_value = Some(value);
        } else {
            current_node.exact_value = Some(value);
        }
    }

    /// Obtains a reference to the configuration value associated with the provided multi-key, if it exists
    #[inline]
    pub(in crate::server) fn get(&self, hostname: &str) -> Option<&T> {
        let labels: Vec<&str> = hostname
            .split('.')
            .rev()
            .filter(|label| !label.is_empty())
            .collect();

        let mut current_node = &self.root;
        let mut remaining = labels.as_slice();
        let mut previous_value = None;
        let mut value = current_node.wildcard_value.as_ref();
        while let Some((first_label, following)) = remaining.split_first()
            && let Some(edge) = current_node.children.get(*first_label)
            && let Some((edge_labels, below_edge)) =
                following.split_at_checked(edge.remaining_labels.len())
            && edge_labels == edge.remaining_labels
        {
            current_node = &edge.child;
            remaining = below_edge;
            if current_node.wildcard_value.is_some() {
                previous_value = value;
                value = current_node.wildcard_value.as_ref();
            }
        }

        if remaining.is_empty() {
            // An exact value outranks a wildcard value, and a wildcard does not
            // match the name it is defined on.
            // FIXME: when the last node has no wildcard value, this also drops
            // the value of the closest wildcard above it. With `*.example.com`,
            // `a.sub.example.com` and `b.sub.example.com`, the wildcard does not
            // match `sub.example.com`.
            value = previous_value;
            if let Some(exact_value) = current_node.exact_value.as_ref() {
                value = Some(exact_value);
            }
        }

        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hostname_radix_tree_shared_labels_are_found_in_any_order() {
        // The longer names both end in `example.com` and differ in the label
        // before it.
        let hostnames = ["example.com", "a.b.example.com", "a.c.example.com"];
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let mut tree = HostnameRadixTree::new();
            for index in order {
                tree.insert(hostnames[index], index);
            }
            for (index, hostname) in hostnames.iter().enumerate() {
                assert_eq!(tree.get(hostname), Some(&index), "{hostname}, {order:?}");
            }
        }
    }

    #[test]
    fn test_hostname_radix_tree_part_of_an_edge_does_not_match() {
        let mut tree = HostnameRadixTree::new();
        tree.insert("a.b.example.com", 42);
        for hostname in ["com", "example.com", "b.example.com", "x.b.example.com"] {
            assert_eq!(tree.get(hostname), None, "{hostname}");
        }
    }

    #[test]
    fn test_hostname_radix_tree_siblings_are_separate() {
        let mut tree = HostnameRadixTree::new();
        tree.insert("com.example", 1);
        tree.insert("com.test", 2);
        tree.insert("example", 3);
        assert_eq!(tree.get("com.example"), Some(&1));
        assert_eq!(tree.get("com.test"), Some(&2));
        assert_eq!(tree.get("example"), Some(&3));
        assert_eq!(tree.get("test"), None);
    }

    #[test]
    fn test_hostname_radix_tree_insert_and_get_exact() {
        let mut tree = HostnameRadixTree::new();
        tree.insert("example.com", 42);
        assert_eq!(tree.get("example.com"), Some(&42));
        assert_eq!(tree.get("test.com"), None);
    }

    #[test]
    fn test_hostname_radix_tree_insert_and_get_wildcard() {
        let mut tree = HostnameRadixTree::new();
        tree.insert("*.example.com", 42);
        assert_eq!(tree.get("test.example.com"), Some(&42));
        assert_eq!(tree.get("example.com"), None);
    }

    #[test]
    fn test_hostname_radix_tree_insert_and_get_overlap() {
        let mut tree = HostnameRadixTree::new();
        tree.insert("example.com", 42);
        tree.insert("*.example.com", 100);
        assert_eq!(tree.get("example.com"), Some(&42));
        assert_eq!(tree.get("test.example.com"), Some(&100));
    }

    #[test]
    fn test_hostname_radix_tree_insert_and_get_non_existent() {
        let mut tree = HostnameRadixTree::new();
        tree.insert("example.com", 42);
        assert_eq!(tree.get("nonexistent.com"), None);
    }

    #[test]
    fn test_hostname_radix_tree_insert_and_get_empty_key() {
        let mut tree = HostnameRadixTree::new();
        tree.insert("", 42);
        assert_eq!(tree.get(""), Some(&42));
    }
}

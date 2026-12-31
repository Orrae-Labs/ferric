# Where this crate comes from

This is `instant-acme` 0.8.6 from crates.io, commit `ed66a878081102ce4dc3617fabedb45bbd6d3f10` of <https://github.com/djc/instant-acme>, under the license in `LICENSE`. Ferric owns this copy and changes it.

It is not a member of the workspace yet, because it does not follow the rules of the other crates.

The examples and integration tests of the original are left out, and so is what Ferric does not use: the `ring` backend, the default HTTPS client, key and certificate signing request generation with `rcgen`, and the parts of the API without a caller. `git log -- vendor/instant-acme` shows every change since the import.

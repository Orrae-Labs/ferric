//! `status` behind `basic_auth` and `auth_to`.

use super::support::{Ferron, free_port, get_authorized, get_path};
use super::{GLOBAL, Lab};

const STATUSES: &str = r#"
    location /content {
        status 200 {
            body "for users"
        }
    }
    location /empty {
        status 204
    }
    location /explained {
        status 403 {
            body "for users"
        }
    }
    location /denied {
        status 403
    }
    location /blocked {
        block "127.0.0.1"
        status 200
    }
    location /moved {
        status 302 {
            location /elsewhere
        }
    }
"#;

/// Statuses of the paths in [`STATUSES`] for a client without a login.
const WITHOUT_LOGIN: [(&str, u16); 6] = [
    ("content", 401),
    ("empty", 401),
    ("explained", 401),
    ("denied", 403),
    ("blocked", 403),
    ("moved", 302),
];

// Requirement: a client gets the content of a `status` only after the login,
// and denials and redirects without one.
#[test]
fn content_needs_the_login() {
    let lab = Lab::new();
    let (auth, edge) = (free_port(), free_port());
    let _auth_backend = Ferron::start(
        lab.path(),
        "auth",
        auth,
        &format!(
            r"
{GLOBAL}
*:{auth} {{
    location /yes {{
        status 200
    }}
    location /no {{
        status 401
    }}
}}
"
        ),
    );
    let _edge = Ferron::start(
        lab.path(),
        "edge",
        edge,
        &format!(
            r#"
{GLOBAL}
*:{edge} {{
    location /basic {{
        basic_auth {{
            users {{
                alice "$argon2id$v=19$m=19456,t=2,p=1$1XZH7AjwFRBV5f1z+BirSw$aHX2OgWWGHjtMy07YE+a6YOK0UQKS7GK5ZUMEcWGE74"
            }}
        }}
        {STATUSES}
        location /health {{
            basic_auth false
            status 200 {{
                body "healthy"
            }}
        }}
    }}
    location /refused {{
        auth_to "http://127.0.0.1:{auth}/no"
        {STATUSES}
        location /health {{
            auth_to false
            status 200 {{
                body "healthy"
            }}
        }}
    }}
    location /accepted {{
        auth_to "http://127.0.0.1:{auth}/yes"
        {STATUSES}
    }}
}}
"#
        ),
    );

    for login in ["basic", "refused"] {
        for (path, status) in WITHOUT_LOGIN {
            let response = get_path(edge, &format!("/{login}/{path}")).unwrap();
            assert_eq!(response.status, status, "{login} {path}: {response:?}");
            assert!(!response.text.contains("for users"), "{response:?}");
        }
        let response = get_path(edge, &format!("/{login}/health")).unwrap();
        assert_eq!(response.status, 200, "{login}: {response:?}");
        assert!(response.text.contains("healthy"), "{response:?}");
    }

    let basic = "Basic YWxpY2U6c2VjcmV0MTIz";
    for login in ["basic", "accepted"] {
        for (path, status) in [("content", 200), ("empty", 204), ("explained", 403)] {
            let response = get_authorized(edge, &format!("/{login}/{path}"), basic).unwrap();
            assert_eq!(response.status, status, "{login} {path}: {response:?}");
            assert_eq!(
                response.text.contains("for users"),
                path != "empty",
                "{response:?}"
            );
        }
    }
}

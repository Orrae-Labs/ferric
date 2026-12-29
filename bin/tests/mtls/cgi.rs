//! What a CGI program gets from Ferric.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::support::{Ferric, connect, free_port, get_path, get_unix};
use crate::{ECHO, GLOBAL, Lab};

/// Lists its open files. `ls` opens the directory itself.
const SCRIPT: &str = "#!/bin/sh\nprintf 'Content-Type: text/plain\\n\\n'\n\
                      ls -l /proc/self/fd | sed -n 's/^.* \\([0-9]* -> .*\\)$/fd \\1/p'\n";

/// Writes `script` to the CGI programs of `root`.
fn add_program(root: &Path, name: &str, script: &str) {
    let programs = root.join("cgi-bin");
    std::fs::create_dir_all(&programs).unwrap();
    let program = programs.join(name);
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
}

// Requirement: a CGI program has only its own input and outputs. A socket that it held would stay
// open after Ferric has closed it, and it could use the listeners, connections and logs.
#[test]
fn a_cgi_program_inherits_no_files() {
    for io_uring in [true, false] {
        let lab = Lab::new();
        let root = lab.path().join("www");
        add_program(&root, "files.sh", SCRIPT);
        std::fs::write(root.join("large.bin"), vec![b'x'; 4 << 20]).unwrap();

        let socket = lab.path().join("backend.sock");
        let _unix_backend = Ferric::start_unix(
            lab.path(),
            "unix",
            &socket,
            &format!(
                "{{\nunix \"{}\"\n}}\n*:8080 {{\n{ECHO}\n}}\n",
                socket.display()
            ),
        );
        let backend_port = free_port();
        let _tcp_backend = Ferric::start(
            lab.path(),
            "tcp",
            backend_port,
            &format!("{GLOBAL}\n*:{backend_port} {{\n{ECHO}\n}}\n"),
        );

        let port = free_port();
        let config = format!(
            "{{\nruntime {{\nio_uring {io_uring}\n}}\ntcp {{\nlisten \"0.0.0.0\"\n}}\n}}\n*:{port} {{\nroot \"{}\"\ncgi\n\
             log \"{}\"\n\
             location \"/tcp\" {{\nproxy \"http://127.0.0.1:{backend_port}\"\n}}\n\
             location \"/unix\" {{\nproxy {{\nupstream \"http://localhost\" {{\nunix \"{}\"\n}}\n}}\n}}\n}}\n",
            root.display(),
            lab.path().join("access.log").display(),
            socket.display(),
        );
        let ferric = Ferric::start(lab.path(), "edge", port, &config);
        assert!(get_unix(&socket, "localhost").is_ok());

        let is_done = &AtomicBool::new(false);
        std::thread::scope(|scope| {
            for path in ["/tcp", "/unix", "/large.bin"] {
                for _ in 0..2 {
                    scope.spawn(move || {
                        while !is_done.load(Ordering::Relaxed) {
                            let response = get_path(port, path).unwrap();
                            assert_eq!(response.status, 200, "{path}");
                        }
                    });
                }
            }
            let lists: Vec<_> = (0..40)
                .map(|_| get_path(port, "/cgi-bin/files.sh"))
                .collect();
            is_done.store(true, Ordering::Relaxed);
            for list in lists {
                let list = list.unwrap().text;
                let files: Vec<_> = list
                    .lines()
                    .filter_map(|line| line.strip_prefix("fd "))
                    .filter(|file| !file.ends_with("/fd"))
                    .collect();
                let is_expected = |(number, file): (usize, &&str)| {
                    file.starts_with(&format!("{number} -> pipe:"))
                };
                assert!(
                    files.len() == 3 && files.iter().enumerate().all(is_expected),
                    "io_uring {io_uring}: {list}\n{}",
                    ferric.log()
                );
            }
        });
    }
}

// Requirement: RFC 9112 section 6.3 and RFC 9110 section 8.6. A client can always tell where a
// response ends, whatever length a program gives.
#[test]
fn a_wrong_length_does_not_reach_the_next_response() {
    const NEXT: &str = "GET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    let lab = Lab::new();
    let root = lab.path().join("www");
    let port = free_port();
    let config = format!(
        "{GLOBAL}\n*:{port} {{\nroot \"{}\"\ncgi\nlocation \"/next\" {{\nstatus 204\n}}\n}}\n",
        root.display()
    );
    for (name, fields) in [
        ("long.sh", "Content-Length: 5"),
        ("short.sh", "Content-Length: 500"),
        ("two.sh", "Content-Length: 5\\nContent-Length: 9"),
        ("sign.sh", "Content-Length: +11"),
    ] {
        let script =
            format!("#!/bin/sh\nprintf 'Content-Type: text/plain\\n{fields}\\n\\nhello world'\n");
        add_program(&root, name, &script);
    }
    let _ferric = Ferric::start(lab.path(), "edge", port, &config);
    let exchange = |method: &str, name: &str| {
        let mut stream = connect(port).unwrap();
        let request = format!("{method} /cgi-bin/{name} HTTP/1.1\r\nHost: a\r\n\r\n{NEXT}");
        stream.write_all(request.as_bytes()).unwrap();
        let mut text = String::new();
        // Ferric can reset the connection, because it does not read the rest.
        let _reset = stream.read_to_string(&mut text);
        text
    };

    let long = exchange("GET", "long.sh");
    assert!(long.ends_with("\r\n\r\nhello"), "{long}");
    let short = exchange("GET", "short.sh");
    assert!(!short.contains(" 204 "), "{short}");
    for method in ["GET", "HEAD"] {
        for name in ["two.sh", "sign.sh"] {
            let refused = exchange(method, name);
            assert!(
                refused.starts_with("HTTP/1.1 5"),
                "{method} {name}: {refused}"
            );
            assert!(!refused.contains("hello"), "{method} {name}: {refused}");
        }
    }
}

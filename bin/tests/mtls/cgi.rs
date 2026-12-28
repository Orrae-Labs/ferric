//! What a CGI program gets from Ferron.

use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::support::{Ferron, free_port, get_path, get_unix};
use crate::{ECHO, GLOBAL, Lab};

/// Lists its open files. `ls` opens the directory itself.
const SCRIPT: &str = "#!/bin/sh\nprintf 'Content-Type: text/plain\\n\\n'\n\
                      ls -l /proc/self/fd | sed -n 's/^.* \\([0-9]* -> .*\\)$/fd \\1/p'\n";

// Requirement: a CGI program has only its own input and outputs. A socket that it held would stay
// open after Ferron has closed it, and it could use the listeners, connections and logs.
#[test]
fn a_cgi_program_inherits_no_files() {
    for io_uring in [true, false] {
        let lab = Lab::new();
        let root = lab.path().join("www");
        let programs = root.join("cgi-bin");
        std::fs::create_dir_all(&programs).unwrap();
        std::fs::write(root.join("large.bin"), vec![b'x'; 4 << 20]).unwrap();
        let program = programs.join("files.sh");
        std::fs::write(&program, SCRIPT).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();

        let socket = lab.path().join("backend.sock");
        let _unix_backend = Ferron::start_unix(
            lab.path(),
            "unix",
            &socket,
            &format!(
                "{{\nunix \"{}\"\n}}\n*:8080 {{\n{ECHO}\n}}\n",
                socket.display()
            ),
        );
        let backend_port = free_port();
        let _tcp_backend = Ferron::start(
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
        let ferron = Ferron::start(lab.path(), "edge", port, &config);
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
                    ferron.log()
                );
            }
        });
    }
}

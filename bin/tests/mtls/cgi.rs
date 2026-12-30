//! What a CGI program gets from Ferric.

use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::support::{
    Ferric, connect, free_port, get_path, get_unix, read_head, read_until_closed, wait_until,
};
use crate::{ECHO, GLOBAL, Lab};

/// Lists its open files. `ls` opens the directory itself.
const SCRIPT: &str = "#!/bin/sh\nprintf 'Content-Type: text/plain\\n\\n'\n\
                      ls -l /proc/self/fd | sed -n 's/^.* \\([0-9]* -> .*\\)$/fd \\1/p'\n";

/// Writes `script` to the CGI programs of `root`.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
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
        ("two.sh", "Content-Length: 5\\nContent-Length: 9"),
        ("sign.sh", "Content-Length: +11"),
    ] {
        let script =
            format!("#!/bin/sh\nprintf 'Content-Type: text/plain\\n{fields}\\n\\nhello world'\n");
        add_program(&root, name, &script);
    }
    // This one ends after the client has read what there is.
    let is_read = lab.path().join("is-read");
    let script = format!(
        "#!/bin/sh\nprintf 'Content-Type: text/plain\\nContent-Length: 500\\n\\nhello world'\n\
         while [ -d '{}' ] && ! [ -e '{}' ]; do sleep 0.1; done\n",
        root.display(),
        is_read.display()
    );
    add_program(&root, "short.sh", &script);
    let _ferric = Ferric::start(lab.path(), "edge", port, &config);
    let start = |method: &str, name: &str| {
        let mut stream = connect(port).unwrap();
        let request = format!("{method} /cgi-bin/{name} HTTP/1.1\r\nHost: a\r\n\r\n{NEXT}");
        stream.write_all(request.as_bytes()).unwrap();
        stream
    };
    let exchange = |method: &str, name: &str| {
        let stream = start(method, name);
        // Ferric can reset the connection, because it does not read the rest.
        String::from_utf8(read_until_closed(stream).unwrap()).unwrap()
    };

    let long = exchange("GET", "long.sh");
    assert!(long.ends_with("\r\n\r\nhello"), "{long}");

    let mut stream = start("GET", "short.sh");
    let head = String::from_utf8(read_head(&mut stream).unwrap()).unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    let mut body = [0; 11];
    stream.read_exact(&mut body).unwrap();
    assert_eq!(&body, b"hello world");
    std::fs::write(&is_read, "").unwrap();
    assert_eq!(read_until_closed(stream).unwrap(), b"");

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

/// Tells its process ID, starts a process that does the same, and waits for a signal. It notes
/// `SIGTERM` in the file `terminated`, and exits then unless its query is `stay`.
const ENDLESS: &str = "#!/bin/sh\n\
     printf 'Content-Type: text/plain\\n\\n'\n\
     grep -E '^Sig(Blk|Ign):' /proc/self/status\n\
     trap 'echo x >> terminated; [ \"$QUERY_STRING\" = stay ] || exit' TERM\n\
     sleep 1000 & echo \"pid $$ $!\"\n\
     while :; do sleep 0.01; done\n";

/// Reads the output of [`ENDLESS`] up to the process IDs.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn begin_endless(port: u16, query: &str) -> (std::net::TcpStream, String, Vec<u32>) {
    let mut stream = connect(port).unwrap();
    write!(
        stream,
        "GET /cgi-bin/endless.sh?{query} HTTP/1.1\r\nHost: localhost\r\n\r\n"
    )
    .unwrap();
    let mut output = String::new();
    loop {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        output.push(char::from(byte[0]));
        if let Some((_, ids)) = output.split_once("pid ")
            && let Some((ids, _)) = ids.split_once('\n')
        {
            let ids = ids.split_whitespace().map(|id| id.parse().unwrap());
            return (stream, output.clone(), ids.collect());
        }
    }
}

/// Whether a process is there that has not exited.
#[expect(clippy::unwrap_used, reason = "a failed step must fail the test")]
fn is_running(process: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{process}/stat"))
        .is_ok_and(|stat| !stat.rsplit_once(") ").unwrap().1.starts_with('Z'))
}

// Requirement: a program without a complete response does not outlive the server, and neither do
// the processes that it has started. It gets one `SIGTERM` so that it can clean up. If it does not
// exit, or if a second signal says that the stop has to hurry, it is killed. Nothing that Ferric
// does with signals reaches it: none is blocked or ignored.
#[test]
fn a_program_does_not_outlive_the_server() {
    for (query, is_hurried) in [("", false), ("stay", false), ("stay", true)] {
        let lab = Lab::new();
        let root = lab.path().join("www");
        add_program(&root, "endless.sh", ENDLESS);
        let port = free_port();
        let timeout = if is_hurried { "1h" } else { "1s" };
        let config = format!(
            "{{\nshutdown_timeout \"{timeout}\"\ntcp {{\nlisten \"0.0.0.0\"\n}}\n}}\n\
             *:{port} {{\nroot \"{}\"\ncgi\n}}\n",
            root.display()
        );
        let mut ferric = Ferric::start(lab.path(), "edge", port, &config);
        let (client, output, processes) = begin_endless(port, query);
        let no_signals = "0000000000000000";
        assert!(
            output.contains(&format!("SigBlk:\t{no_signals}")),
            "{output}"
        );
        assert!(
            output.contains(&format!("SigIgn:\t{no_signals}")),
            "{output}"
        );
        assert_eq!(processes.len(), 2);
        assert!(processes.iter().copied().all(is_running));

        ferric.stop();
        if is_hurried {
            wait_until("the signal has arrived", || {
                ferric.log().contains("SIGTERM")
            });
            ferric.stop();
        }
        assert_eq!(ferric.exit_status().code(), Some(0), "{}", ferric.log());
        wait_until("the processes are gone", || {
            !processes.iter().copied().any(is_running)
        });
        let terminated = std::fs::read_to_string(root.join("cgi-bin/terminated"));
        if !is_hurried {
            assert_eq!(terminated.unwrap(), "x\n");
        }
        drop(client);
    }
}

// Requirement: the same if the second signal comes while the server waits for the program to exit,
// however long that took so far.
#[test]
fn a_second_signal_kills_a_program_that_was_asked_to_exit() {
    let lab = Lab::new();
    let root = lab.path().join("www");
    add_program(&root, "endless.sh", ENDLESS);
    let port = free_port();
    let config = format!(
        "{{\nshutdown_timeout \"0s\"\ntcp {{\nlisten \"0.0.0.0\"\n}}\n}}\n\
         *:{port} {{\nroot \"{}\"\ncgi\n}}\n",
        root.display()
    );
    let mut ferric = Ferric::start(lab.path(), "edge", port, &config);
    let (_client, _output, processes) = begin_endless(port, "stay");
    ferric.stop();
    wait_until("the program is asked to exit", || {
        root.join("cgi-bin/terminated").exists()
    });
    // Longer than the hooks get after the second signal.
    std::thread::sleep(std::time::Duration::from_millis(800));
    assert!(!ferric.has_ended());
    ferric.stop();
    assert_eq!(ferric.exit_status().code(), Some(0), "{}", ferric.log());
    assert!(!processes.iter().copied().any(is_running));
}

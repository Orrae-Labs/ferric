use std::any::Any;
use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::io::{self, ErrorKind};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::ptr;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use mio::{Interest, Token};
use slab::Slab;
use smallvec::SmallVec;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FileReplaceCompletionInformation, NtCancelIoFileEx, NtCreateFile, NtSetInformationFile,
    FILE_COMPLETION_INFORMATION, FILE_OPEN,
};
use windows_sys::Wdk::System::IO::NtDeviceIoControlFile;
use windows_sys::Win32::Foundation::{
    RtlNtStatusToDosError, ERROR_ABANDONED_WAIT_0, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS,
    OBJ_CASE_INSENSITIVE, UNICODE_STRING, WAIT_TIMEOUT,
};
use windows_sys::Win32::Networking::WinSock::{
    self as WinSock, INVALID_SOCKET, SIO_BASE_HANDLE, SIO_BSP_HANDLE_POLL, SOCKET,
};
use windows_sys::Win32::Storage::FileSystem::{
    SetFileCompletionNotificationModes, FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, CreateIoCompletionPort, GetQueuedCompletionStatusEx, PostQueuedCompletionStatus,
    IO_STATUS_BLOCK, OVERLAPPED, OVERLAPPED_ENTRY,
};

use crate::driver::{CompletionCode, Interruptor, LateResult};
use crate::sys::{os_error_code, size_u32, socket_result, to_socket};
use crate::{
    driver::{Driver, RegistrationMode},
    fd_inner::{InnerRawHandle, RawOsHandle},
    op::Op,
};

const INTERRUPT_KEY: usize = usize::MAX;
const AFD_POLL_COMPLETION_KEY: usize = usize::MAX - 1;
const IOCP_BATCH_SIZE: u32 = 128;

const STATUS_PENDING: NTSTATUS = 0x0000_0103;
const IOCTL_AFD_POLL: u32 = 0x0001_2024;
const FILE_SKIP_SET_EVENT_ON_HANDLE: u8 = 0x02;
const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;

const AFD_POLL_RECEIVE: u32 = 0x0001;
const AFD_POLL_RECEIVE_EXPEDITED: u32 = 0x0002;
const AFD_POLL_SEND: u32 = 0x0004;
const AFD_POLL_DISCONNECT: u32 = 0x0008;
const AFD_POLL_ABORT: u32 = 0x0010;
const AFD_POLL_LOCAL_CLOSE: u32 = 0x0020;
const AFD_POLL_CONNECT: u32 = 0x0040;
const AFD_POLL_ACCEPT: u32 = 0x0080;
const AFD_POLL_CONNECT_FAIL: u32 = 0x0100;

/// How long a driver that goes waits for the operations that it has canceled.
const TEARDOWN_LIMIT: Duration = Duration::from_secs(1);
/// How often it looks for operations that end without a completion.
const TEARDOWN_INTERVAL: Duration = Duration::from_millis(1);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct AfdPollHandleInfo {
    handle: HANDLE,
    events: u32,
    status: NTSTATUS,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AfdPollInfo {
    timeout: i64,
    number_of_handles: u32,
    exclusive: u32,
    handles: [AfdPollHandleInfo; 1],
}

impl AfdPollInfo {
    #[inline]
    const fn new(socket: SOCKET, events: u32) -> Self {
        Self {
            timeout: i64::MAX,
            number_of_handles: 1,
            exclusive: 0,
            handles: [AfdPollHandleInfo {
                handle: socket as HANDLE,
                events,
                status: 0,
            }],
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "a variant of a `pub(crate)` enum holds it, so it cannot be less visible; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct IocpInterruptor {
    port: std::sync::Weak<OwnedHandle>,
}

impl Interruptor for IocpInterruptor {
    #[inline]
    fn interrupt(&self) {
        if let Some(port) = self.port.upgrade() {
            #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
            // SAFETY: `port` keeps the completion port open during the call.
            let _a_full_queue_wakes_the_driver_too = unsafe {
                PostQueuedCompletionStatus(
                    port.as_raw_handle() as HANDLE,
                    0,
                    INTERRUPT_KEY,
                    ptr::null_mut(),
                )
            };
        }
    }
}

/// Whether the port gets the completions of a handle.
///
/// Each operation of the handle has a clone until its completion has arrived. Without the port, the
/// driver would not learn that the system is done with the memory of the operation.
#[derive(Clone, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its users in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PortAssociation(Rc<Cell<bool>>);

impl PortAssociation {
    fn is_awaited(&self) -> bool {
        Rc::strong_count(&self.0) > 1
    }
}

struct Completion {
    /// Open until the operation is done or abandoned.
    handle: HANDLE,
    #[expect(dead_code, reason = "this keeps the handle at the port")]
    association: PortAssociation,
    waiter: Option<Waker>,
    completed: Option<CompletionCode>,
    overlapped: Option<Box<OverlappedCtx>>,
    /// What an operation that was dropped has left for the system to use.
    abandoned: Option<Box<dyn Any>>,
}

impl Completion {
    /// Whether the system can still write to the memory of the operation.
    fn is_running(&self) -> bool {
        self.overlapped.as_ref().is_some_and(|context| {
            #[expect(unsafe_code, reason = "the system writes to this memory meanwhile")]
            // SAFETY: the pointer is to a field of the context. The system can change it at any
            // time, so the read is volatile.
            let status = unsafe { (&raw const context.overlapped.Internal).read_volatile() };
            // The system sets this status when the operation starts, and another one at its end.
            status == STATUS_PENDING.cast_unsigned() as usize
        })
    }
}

#[repr(C)]
struct OverlappedCtx {
    overlapped: OVERLAPPED,
    token: usize,
}

#[repr(C)]
struct AfdIoStatusCtx {
    io_status: IO_STATUS_BLOCK,
    token: usize,
}

struct PollOp {
    registration_token: usize,
    direction: Direction,
    io_status: Box<AfdIoStatusCtx>,
    _input: Box<AfdPollInfo>,
    _output: Box<AfdPollInfo>,
}

/// What a poll waits for. One task can wait to read from a socket while another waits to write.
#[derive(Clone, Copy)]
enum Direction {
    Read,
    Write,
}

impl Direction {
    const fn afd_events(self) -> u32 {
        let of_direction = match self {
            Self::Read => AFD_POLL_RECEIVE | AFD_POLL_RECEIVE_EXPEDITED | AFD_POLL_ACCEPT,
            Self::Write => AFD_POLL_SEND | AFD_POLL_CONNECT | AFD_POLL_CONNECT_FAIL,
        };
        of_direction | AFD_POLL_DISCONNECT | AFD_POLL_ABORT | AFD_POLL_LOCAL_CLOSE
    }
}

#[derive(Default)]
struct DirectionPoll {
    waiter: Option<Waker>,
    poll_token: Option<usize>,
}

struct PollRegistration {
    socket: SOCKET,
    read: DirectionPoll,
    write: DirectionPoll,
}

impl PollRegistration {
    const fn direction_mut(&mut self, direction: Direction) -> &mut DirectionPoll {
        match direction {
            Direction::Read => &mut self.read,
            Direction::Write => &mut self.write,
        }
    }
}

enum HandleRegistration {
    Completion,
    Poll(PollRegistration),
}

struct DriverState {
    registrations: Slab<HandleRegistration>,
    completions: Slab<Completion>,
    poll_ops: Slab<PollOp>,
}

/// What a batch of completions leaves to do once the driver is free for other calls: a waker or an
/// abandoned state can run any code when it is woken or dropped.
#[derive(Default)]
struct Finished {
    // Up to 16 completions stay on the stack.
    wakers: SmallVec<[Waker; 16]>,
    abandoned: Vec<Box<dyn Any>>,
}

impl Finished {
    fn settle(self) {
        for waker in self.wakers {
            waker.wake();
        }
        drop(self.abandoned);
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "a variant of a `pub(crate)` enum holds it, so it cannot be less visible; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct IocpDriver {
    port: Arc<OwnedHandle>,
    afd: RefCell<Option<OwnedHandle>>,
    state: RefCell<DriverState>,
}

impl Drop for IocpDriver {
    /// Waits until the system uses none of the memory that the driver owns.
    ///
    /// Each operation and each handle holds the driver, so only abandoned operations and canceled
    /// polls are left.
    fn drop(&mut self) {
        let deadline = Instant::now() + TEARDOWN_LIMIT;
        let timeout_ms = Self::duration_to_timeout_ms(Some(TEARDOWN_INTERVAL));
        while !self.is_unused() && Instant::now() < deadline {
            if self.process_batch(timeout_ms).is_err() {
                break;
            }
        }
        if !self.is_unused() {
            let state = self.state.get_mut();
            let completions = std::mem::take(&mut state.completions);
            let poll_ops = std::mem::take(&mut state.poll_ops);
            #[expect(
                clippy::mem_forget,
                reason = "the system can still write to this memory"
            )]
            std::mem::forget((completions, poll_ops));
        }
    }
}

impl IocpDriver {
    /// Whether the system uses no memory of the driver.
    ///
    /// This looks at each operation itself, so a completion that never arrives does not matter.
    fn is_unused(&self) -> bool {
        let state = self.state.borrow();
        state.poll_ops.is_empty()
            && !state
                .completions
                .iter()
                .any(|(_, completion)| completion.is_running())
    }

    #[inline]
    #[expect(
        unsafe_code,
        reason = "each call goes to the system, with raw descriptors and pointers"
    )]
    pub(crate) fn new() -> Result<Self, io::Error> {
        // SAFETY: the call takes no pointers, and makes a new port because it gets no handle.
        let port = unsafe {
            CreateIoCompletionPort(INVALID_HANDLE_VALUE as HANDLE, ptr::null_mut(), 0, 0)
        };
        if port.is_null() {
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            // SAFETY: the system has just made this handle for the caller, and nothing else has it.
            port: Arc::new(unsafe { OwnedHandle::from_raw_handle(port as RawHandle) }),
            afd: RefCell::new(None),
            state: RefCell::new(DriverState {
                registrations: Slab::with_capacity(1024),
                completions: Slab::with_capacity(1024),
                poll_ops: Slab::with_capacity(1024),
            }),
        })
    }

    /// Stores the waker, and returns the one that is not needed any more.
    ///
    /// To drop a waker can run any code, so the caller drops it once nothing is borrowed.
    #[inline]
    #[must_use]
    fn update_waiter(waiter_slot: &mut Option<Waker>, waker: Waker) -> Option<Waker> {
        if waiter_slot
            .as_ref()
            .is_some_and(|waiter| waiter.will_wake(&waker))
        {
            Some(waker)
        } else {
            waiter_slot.replace(waker)
        }
    }

    #[inline]
    fn iocp_handle(&self) -> HANDLE {
        self.port.as_raw_handle() as HANDLE
    }

    #[inline]
    const fn status_is_success(status: NTSTATUS) -> bool {
        status >= 0
    }

    #[inline]
    fn ntstatus_to_io_error(status: NTSTATUS) -> io::Error {
        io::Error::from_raw_os_error(Self::ntstatus_to_os_error(status))
    }

    /// The error code of Windows for the status, or the status itself if it has none.
    #[inline]
    fn ntstatus_to_os_error(status: NTSTATUS) -> i32 {
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        // SAFETY: the call only looks the number up.
        let code = unsafe { RtlNtStatusToDosError(status) };
        if code == 0 {
            status
        } else {
            os_error_code(code)
        }
    }

    #[inline]
    const fn raw_os_handle_to_windows_handle(handle: RawOsHandle) -> HANDLE {
        match handle {
            RawOsHandle::Socket(socket) => socket as HANDLE,
            RawOsHandle::Handle(handle) => handle as HANDLE,
        }
    }

    #[inline]
    fn raw_os_handle_to_socket(handle: RawOsHandle) -> Result<SOCKET, io::Error> {
        match handle {
            RawOsHandle::Socket(socket) => Ok(to_socket(socket)),
            RawOsHandle::Handle(_) => Err(io::Error::new(
                ErrorKind::Unsupported,
                "poll mode currently supports sockets only on Windows",
            )),
        }
    }

    #[inline]
    fn duration_to_timeout_ms(timeout: Option<Duration>) -> u32 {
        timeout.map_or(u32::MAX, |timeout| {
            // Rounded up, or the runtime would spin through the last millisecond.
            u32::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(u32::MAX)
        })
    }

    #[inline]
    fn completion_result_from_entry(entry: &OVERLAPPED_ENTRY) -> CompletionCode {
        if entry.Internal == 0 {
            return CompletionCode::from(entry.dwNumberOfBytesTransferred);
        }

        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_possible_wrap,
            reason = "the low 32 bits of `Internal` are the status"
        )]
        let status = entry.Internal as NTSTATUS;
        -CompletionCode::from(Self::ntstatus_to_os_error(status))
    }

    #[inline]
    fn get_base_socket(socket: SOCKET, ioctl: u32) -> Result<SOCKET, io::Error> {
        let mut base_socket: SOCKET = INVALID_SOCKET;
        let mut bytes: u32 = 0;
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        // SAFETY: `base_socket` has room for the length that is given.
        socket_result(unsafe {
            WinSock::WSAIoctl(
                socket,
                ioctl,
                ptr::null_mut(),
                0,
                (&raw mut base_socket).cast(),
                size_u32::<SOCKET>(),
                &raw mut bytes,
                ptr::null_mut(),
                None,
            )
        })?;

        Ok(base_socket)
    }

    #[inline]
    fn resolve_base_socket(mut socket: SOCKET) -> Result<SOCKET, io::Error> {
        loop {
            if let Ok(base_socket) = Self::get_base_socket(socket, SIO_BASE_HANDLE) {
                return Ok(base_socket);
            }

            match Self::get_base_socket(socket, SIO_BSP_HANDLE_POLL) {
                Ok(base_socket) if base_socket != INVALID_SOCKET && base_socket != socket => {
                    socket = base_socket;
                }
                Ok(_) => {
                    return Err(io::Error::other(
                        "failed to resolve base socket for AFD polling",
                    ))
                }
                Err(err) => return Err(err),
            }
        }
    }

    #[inline]
    #[expect(
        unsafe_code,
        reason = "each call goes to the system, with raw descriptors and pointers"
    )]
    fn open_afd_handle() -> Result<OwnedHandle, io::Error> {
        let device_name = format!("\\Device\\Afd\\zincio-{}", std::process::id());
        let mut device_name_utf16: Vec<u16> = device_name.encode_utf16().collect();
        let name_len =
            u16::try_from(size_of_val(device_name_utf16.as_slice())).map_err(io::Error::other)?;

        let object_name = UNICODE_STRING {
            Length: name_len,
            MaximumLength: name_len,
            Buffer: device_name_utf16.as_mut_ptr(),
        };
        let object_attributes = OBJECT_ATTRIBUTES {
            Length: size_u32::<OBJECT_ATTRIBUTES>(),
            RootDirectory: ptr::null_mut(),
            ObjectName: &raw const object_name,
            Attributes: OBJ_CASE_INSENSITIVE,
            SecurityDescriptor: ptr::null(),
            SecurityQualityOfService: ptr::null(),
        };

        let mut afd_handle: HANDLE = ptr::null_mut();
        let mut create_status = IO_STATUS_BLOCK::default();
        // SAFETY: the name, the attributes and both results outlive the call.
        let status = unsafe {
            NtCreateFile(
                &raw mut afd_handle,
                SYNCHRONIZE_ACCESS,
                &raw const object_attributes,
                &raw mut create_status,
                ptr::null(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                FILE_OPEN,
                0,
                ptr::null(),
                0,
            )
        };

        if !Self::status_is_success(status) {
            return Err(Self::ntstatus_to_io_error(status));
        }
        if afd_handle.is_null() {
            return Err(io::Error::other("NtCreateFile returned a null AFD handle"));
        }

        // SAFETY: the system has just opened this handle for the caller, and nothing else has it.
        Ok(unsafe { OwnedHandle::from_raw_handle(afd_handle as RawHandle) })
    }

    #[inline]
    #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
    fn ensure_afd_handle(&self) -> Result<HANDLE, io::Error> {
        if let Some(afd) = self.afd.borrow().as_ref() {
            return Ok(afd.as_raw_handle() as HANDLE);
        }

        let afd = Self::open_afd_handle()?;
        let afd_handle = afd.as_raw_handle() as HANDLE;

        // SAFETY: `afd` and the port are open, and no pointer is passed.
        let completion_port = unsafe {
            CreateIoCompletionPort(afd_handle, self.iocp_handle(), AFD_POLL_COMPLETION_KEY, 0)
        };
        if completion_port.is_null() {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `afd` is open.
        if unsafe { SetFileCompletionNotificationModes(afd_handle, FILE_SKIP_SET_EVENT_ON_HANDLE) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }

        *self.afd.borrow_mut() = Some(afd);
        Ok(afd_handle)
    }

    #[inline]
    fn arm_poll_operation(
        &self,
        registration_token: usize,
        socket: SOCKET,
        direction: Direction,
    ) -> Result<(), io::Error> {
        let afd_handle = self.ensure_afd_handle()?;

        let (poll_token, io_status_ptr, input_ptr, output_ptr) = {
            let mut state = self.state.borrow_mut();

            match state.registrations.get_mut(registration_token) {
                Some(HandleRegistration::Poll(registration)) => {
                    if registration.direction_mut(direction).poll_token.is_some() {
                        return Ok(());
                    }
                }
                Some(HandleRegistration::Completion) => {
                    return Err(io::Error::new(
                        ErrorKind::Unsupported,
                        format!(
                            "I/O token {registration_token} is registered for completion mode, not poll mode"
                        ),
                    ));
                }
                None => {
                    return Err(io::Error::new(
                        ErrorKind::NotFound,
                        format!(
                            "I/O token {registration_token} is not registered with this driver"
                        ),
                    ));
                }
            }

            let mut input = Box::new(AfdPollInfo::new(socket, direction.afd_events()));
            let mut output = Box::new(AfdPollInfo::new(socket, 0));

            let poll_entry = state.poll_ops.vacant_entry();
            let poll_token = poll_entry.key();
            let mut io_status = Box::new(AfdIoStatusCtx {
                io_status: IO_STATUS_BLOCK::default(),
                token: poll_token,
            });

            let io_status_ptr = &raw mut io_status.io_status;
            let input_ptr = (&raw mut *input).cast();
            let output_ptr = (&raw mut *output).cast();

            poll_entry.insert(PollOp {
                registration_token,
                direction,
                io_status,
                _input: input,
                _output: output,
            });
            if let Some(HandleRegistration::Poll(registration)) =
                state.registrations.get_mut(registration_token)
            {
                registration.direction_mut(direction).poll_token = Some(poll_token);
            }

            (poll_token, io_status_ptr, input_ptr, output_ptr)
        };

        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        // SAFETY: the AFD handle is open, and the pointers are to boxes that `poll_ops` keeps until
        // the completion arrives.
        let status = unsafe {
            NtDeviceIoControlFile(
                afd_handle,
                ptr::null_mut(),
                None,
                io_status_ptr as *const c_void,
                io_status_ptr,
                IOCTL_AFD_POLL,
                input_ptr,
                size_u32::<AfdPollInfo>(),
                output_ptr,
                size_u32::<AfdPollInfo>(),
            )
        };

        if Self::status_is_success(status) || status == STATUS_PENDING {
            return Ok(());
        }

        let mut state = self.state.borrow_mut();
        state.poll_ops.remove(poll_token);
        if let Some(HandleRegistration::Poll(registration)) =
            state.registrations.get_mut(registration_token)
        {
            registration.direction_mut(direction).poll_token = None;
        }

        Err(Self::ntstatus_to_io_error(status))
    }

    #[inline]
    fn cancel_poll_operation(&self, poll_token: usize) {
        let afd_handle = {
            let afd = self.afd.borrow();
            let Some(afd) = afd.as_ref() else {
                return;
            };
            afd.as_raw_handle() as HANDLE
        };

        let io_status_ptr = {
            let state = self.state.borrow();
            let Some(poll_op) = state.poll_ops.get(poll_token) else {
                return;
            };
            &raw const poll_op.io_status.io_status
        };

        let mut cancel_status = IO_STATUS_BLOCK::default();
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        // SAFETY: the AFD handle is open. The status only names the poll, and `poll_ops` has it.
        let _a_poll_that_has_ended_cannot_be_canceled =
            unsafe { NtCancelIoFileEx(afd_handle, io_status_ptr, &raw mut cancel_status) };
    }

    /// Takes the handle away from the port, so that another one can get it.
    ///
    /// It stays if an abandoned operation still runs. Its completion arrives also if the handle is
    /// closed meanwhile.
    #[inline]
    fn disassociate_iocp_handle(&self, handle: &InnerRawHandle) {
        let association = &handle.association;
        if !association.0.get() {
            return;
        }
        if association.is_awaited() {
            // Many canceled operations end at once.
            let _the_next_wait_reports_the_error = self.process_ready_completions();
        }
        if association.is_awaited() {
            return;
        }
        let windows_handle = Self::raw_os_handle_to_windows_handle(handle.handle);
        let info: FILE_COMPLETION_INFORMATION = FILE_COMPLETION_INFORMATION {
            Port: std::ptr::null_mut(),
            Key: std::ptr::null_mut(),
        };
        let mut status = IO_STATUS_BLOCK::default();
        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        // SAFETY: the registration ends before its handle is closed, and `info` has the length that
        // is given.
        let result = unsafe {
            NtSetInformationFile(
                windows_handle,
                &raw mut status,
                (&raw const info).cast::<c_void>(),
                size_u32::<FILE_COMPLETION_INFORMATION>(),
                FileReplaceCompletionInformation,
            )
        };
        // Systems before Windows 8.1 cannot do this.
        association.0.set(!Self::status_is_success(result));
    }

    #[inline]
    fn process_entries<'a>(&self, entries: impl Iterator<Item = &'a OVERLAPPED_ENTRY>) {
        let mut finished = Finished::default();
        let mut state = self.state.borrow_mut();
        for entry in entries {
            if entry.lpCompletionKey == INTERRUPT_KEY {
                continue;
            }

            if entry.lpCompletionKey == AFD_POLL_COMPLETION_KEY {
                if entry.lpOverlapped.is_null() {
                    continue;
                }

                #[expect(
                    unsafe_code,
                    reason = "the system gives the context back as a raw pointer"
                )]
                // SAFETY: every AFD poll submission passes a pointer to AfdIoStatusCtx::io_status,
                // and AfdIoStatusCtx is repr(C) with io_status as its first field.
                let poll_token = unsafe { (*entry.lpOverlapped.cast::<AfdIoStatusCtx>()).token };
                if let Some(poll) = state.poll_ops.try_remove(poll_token) {
                    if let Some(HandleRegistration::Poll(registration)) =
                        state.registrations.get_mut(poll.registration_token)
                    {
                        let ended = registration.direction_mut(poll.direction);
                        // The canceled poll of a handle that is gone can name its successor.
                        if ended.poll_token == Some(poll_token) {
                            ended.poll_token = None;
                            finished.wakers.extend(ended.waiter.take());
                        }
                    }
                }
                continue;
            }

            if entry.lpOverlapped.is_null() {
                continue;
            }

            #[expect(
                unsafe_code,
                reason = "the system gives the context back as a raw pointer"
            )]
            // SAFETY: every OVERLAPPED pointer submitted by completion operations points to the
            // first field of OverlappedCtx (repr(C), first field), and lives in Completion::overlapped
            // until consumed here.
            let completion_token = unsafe { (*entry.lpOverlapped.cast::<OverlappedCtx>()).token };
            if let Some(completion) = state.completions.get_mut(completion_token) {
                completion.completed = Some(Self::completion_result_from_entry(entry));
                completion.overlapped = None;
                finished.wakers.extend(completion.waiter.take());
                if let Some(abandoned) = completion.abandoned.take() {
                    finished.abandoned.push(abandoned);
                    state.completions.remove(completion_token);
                }
            }
        }
        drop(state);
        finished.settle();
    }

    #[inline]
    fn process_batch(&self, timeout_ms: u32) -> Result<usize, io::Error> {
        let mut entries = [OVERLAPPED_ENTRY::default(); IOCP_BATCH_SIZE as usize];
        let mut entries_removed: u32 = 0;

        #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
        // SAFETY: the port is open, and `entries` has room for as many entries as the call is told.
        let success = unsafe {
            GetQueuedCompletionStatusEx(
                self.iocp_handle(),
                entries.as_mut_ptr(),
                IOCP_BATCH_SIZE,
                &raw mut entries_removed,
                timeout_ms,
                0,
            )
        } != 0;

        if !success {
            let err = io::Error::last_os_error();
            let is_code = |code| err.raw_os_error() == Some(os_error_code(code));
            if is_code(WAIT_TIMEOUT) || is_code(ERROR_ABANDONED_WAIT_0) {
                return Ok(0);
            }
            return Err(err);
        }

        if entries_removed == 0 {
            return Ok(0);
        }

        self.process_entries(entries.iter().take(entries_removed as usize));

        Ok(entries_removed as usize)
    }

    #[inline]
    fn process_ready_completions(&self) -> Result<(), io::Error> {
        while self.process_batch(0)? > 0 {}
        Ok(())
    }
}

impl Driver for IocpDriver {
    type Interruptor = IocpInterruptor;

    #[inline]
    #[expect(
        clippy::panic,
        reason = "a port that gives no completions is broken, and `flush` returns no error"
    )]
    fn flush(&self) {
        match self.process_ready_completions() {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => panic!("iocp flush failed while processing completions: {err}"),
        }
    }

    #[inline]
    #[expect(
        clippy::panic,
        reason = "a runtime whose driver cannot wait can only spin, and `wait` returns no error"
    )]
    fn wait(&self, timeout: Option<Duration>) {
        let timeout_ms = Self::duration_to_timeout_ms(timeout);
        match self.process_batch(timeout_ms) {
            Ok(processed) if processed > 0 => {
                if let Err(err) = self.process_ready_completions() {
                    panic!("iocp drain failed while waiting for I/O: {err}");
                }
            }
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => panic!("iocp wait failed while waiting for I/O: {err}"),
        }
    }

    #[inline]
    fn register_handle_with_mode(
        &self,
        handle: &InnerRawHandle,
        _interest: Interest,
        mode: RegistrationMode,
    ) -> Result<Token, io::Error> {
        match mode {
            RegistrationMode::Completion => {
                let token = {
                    let mut state = self.state.borrow_mut();
                    let entry = state.registrations.vacant_entry();
                    let token = Token(entry.key());
                    entry.insert(HandleRegistration::Completion);
                    token
                };
                if handle.association.0.get() {
                    // The driver does not use the key of a handle, so it can stay that of the
                    // earlier registration.
                    return Ok(token);
                }

                let source_handle = Self::raw_os_handle_to_windows_handle(handle.handle);
                #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
                // SAFETY: the handle and the port are open, and no pointer is passed.
                let completion_port = unsafe {
                    CreateIoCompletionPort(source_handle, self.iocp_handle(), token.0, 0)
                };
                if completion_port.is_null() {
                    let mut state = self.state.borrow_mut();
                    state.registrations.remove(token.0);
                    return Err(io::Error::last_os_error());
                }
                handle.association.0.set(true);

                Ok(token)
            }
            RegistrationMode::Poll => {
                let socket = Self::raw_os_handle_to_socket(handle.handle)?;
                let base_socket = Self::resolve_base_socket(socket)?;
                self.ensure_afd_handle()?;

                let mut state = self.state.borrow_mut();
                let entry = state.registrations.vacant_entry();
                let token = Token(entry.key());
                entry.insert(HandleRegistration::Poll(PollRegistration {
                    socket: base_socket,
                    read: DirectionPoll::default(),
                    write: DirectionPoll::default(),
                }));
                Ok(token)
            }
        }
    }

    #[inline]
    fn deregister_handle(&self, handle: &InnerRawHandle) -> Result<(), io::Error> {
        let registration = self
            .state
            .borrow_mut()
            .registrations
            .try_remove(handle.token.0);
        let poll_tokens = match registration {
            Some(HandleRegistration::Completion) => [None, None],
            Some(HandleRegistration::Poll(registration)) => {
                [registration.read.poll_token, registration.write.poll_token]
            }
            None => {
                return Err(io::Error::new(
                    ErrorKind::NotFound,
                    format!(
                        "I/O token {} is not registered with this driver",
                        handle.token.0
                    ),
                ))
            }
        };

        for poll_token in poll_tokens.into_iter().flatten() {
            self.cancel_poll_operation(poll_token);
        }
        self.disassociate_iocp_handle(handle);

        Ok(())
    }

    #[inline]
    fn supports_completion(&self) -> bool {
        true
    }

    #[inline]
    fn submit_completion<O>(&self, op: &mut O, waker: Waker) -> Result<usize, io::Error>
    where
        O: Op,
    {
        let (completion_token, overlapped_ptr) = {
            let handle = op.handle();
            let mut state = self.state.borrow_mut();
            let vacant_completion = state.completions.vacant_entry();
            let completion_token = vacant_completion.key();

            let mut overlapped = Box::new(OverlappedCtx {
                overlapped: OVERLAPPED::default(),
                token: completion_token,
            });
            let overlapped_ptr: *mut OVERLAPPED = &raw mut overlapped.overlapped;

            vacant_completion.insert(Completion {
                handle: Self::raw_os_handle_to_windows_handle(handle.handle),
                association: handle.association.clone(),
                waiter: Some(waker),
                completed: None,
                overlapped: Some(overlapped),
                abandoned: None,
            });

            (completion_token, overlapped_ptr)
        };

        if let Err(err) = op.submit_windows(overlapped_ptr) {
            let unused = self
                .state
                .borrow_mut()
                .completions
                .try_remove(completion_token);
            drop(unused);
            return Err(err);
        }

        Ok(completion_token)
    }

    #[inline]
    fn submit_poll(
        &self,
        handle: &InnerRawHandle,
        waker: Waker,
        interest: Interest,
    ) -> Result<(), io::Error> {
        let direction = if interest.is_writable() {
            Direction::Write
        } else {
            Direction::Read
        };
        let (socket, should_arm, replaced) = {
            let mut state = self.state.borrow_mut();
            let registration = state.registrations.get_mut(handle.token.0).ok_or_else(|| {
                io::Error::new(
                    ErrorKind::NotFound,
                    format!(
                        "I/O token {} is not registered with this driver",
                        handle.token.0
                    ),
                )
            })?;

            let HandleRegistration::Poll(registration) = registration else {
                return Err(io::Error::new(
                    ErrorKind::Unsupported,
                    format!(
                        "I/O token {} is registered for completion mode, not poll mode",
                        handle.token.0
                    ),
                ));
            };

            let socket = registration.socket;
            let poll = registration.direction_mut(direction);
            let replaced = Self::update_waiter(&mut poll.waiter, waker);
            (socket, poll.poll_token.is_none(), replaced)
        };
        drop(replaced);

        if should_arm {
            self.arm_poll_operation(handle.token.0, socket, direction)?;
        }

        Ok(())
    }

    #[inline]
    #[expect(
        clippy::unreachable,
        reason = "another result would let the caller use memory that the system still writes to"
    )]
    fn poll_completion(&self, token: usize, waker: &Waker) -> Poll<CompletionCode> {
        let mut state = self.state.borrow_mut();
        match state.completions.get_mut(token) {
            Some(Completion {
                completed: Some(result),
                ..
            }) => {
                let result = *result;
                state.completions.remove(token);
                Poll::Ready(result)
            }
            Some(completion) => {
                let replaced = Self::update_waiter(&mut completion.waiter, waker.clone());
                drop(state);
                drop(replaced);
                Poll::Pending
            }
            None => unreachable!("an operation in flight has a completion"),
        }
    }

    #[inline]
    fn get_interruptor(&self) -> Self::Interruptor {
        IocpInterruptor {
            port: Arc::downgrade(&self.port),
        }
    }

    #[inline]
    fn abandon_completion(&self, token: usize, _late: LateResult, data: Box<dyn Any>) {
        // The waker and `data` can hold code of the caller, so they are dropped after `state`.
        let mut state = self.state.borrow_mut();
        match state.completions.get_mut(token) {
            Some(completion) if completion.completed.is_none() => {
                let waiter = completion.waiter.take();
                completion.abandoned = Some(data);
                let handle = completion.handle;
                let overlapped = completion
                    .overlapped
                    .as_ref()
                    .map(|context| &raw const context.overlapped);
                drop(state);
                if let Some(overlapped) = overlapped {
                    #[expect(unsafe_code, reason = "Win32 FFI call; no safe wrapper exists")]
                    // SAFETY: the operation still borrows its handle, so this is open. The
                    // completion keeps `overlapped` until the system is done.
                    let _an_operation_that_has_ended_cannot_be_canceled =
                        unsafe { CancelIoEx(handle, overlapped) };
                }
                // The code of the waker can let the driver free `overlapped`.
                drop(waiter);
            }
            Some(_) | None => {
                let finished = state.completions.try_remove(token);
                drop(state);
                drop((finished, data));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::completion_result;

    const STATUS_CANCELLED: NTSTATUS = 0xC000_0120_u32.cast_signed();

    // Requirement: the count of a transfer has 32 bits, and all of them are bytes.
    #[test]
    fn a_large_transfer_is_not_an_error() {
        for transferred in [0, 1, 1 << 31, u32::MAX] {
            let entry = OVERLAPPED_ENTRY {
                dwNumberOfBytesTransferred: transferred,
                ..OVERLAPPED_ENTRY::default()
            };
            let result = completion_result(IocpDriver::completion_result_from_entry(&entry));
            assert_eq!(result.unwrap(), transferred as usize);
        }

        let entry = OVERLAPPED_ENTRY {
            Internal: STATUS_CANCELLED.cast_unsigned() as usize,
            ..OVERLAPPED_ENTRY::default()
        };
        let result = completion_result(IocpDriver::completion_result_from_entry(&entry));
        let aborted = os_error_code(windows_sys::Win32::Foundation::ERROR_OPERATION_ABORTED);
        assert_eq!(result.unwrap_err().raw_os_error(), Some(aborted));
    }
}

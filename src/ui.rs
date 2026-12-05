use std::{
    cell::RefCell,
    ffi::{OsStr, OsString},
    net::IpAddr,
    os::windows::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
    ptr::{null, null_mut},
};

use crate::saved_inputs::{SavedInputs, settings_path};
use anyhow::{Context, Result, ensure};
use swiftparcel::{
    ConnectionKind, Mode, Phase, Session, Snapshot, TcpRole, code_mode, start_receive, start_send,
    start_tcp_receive_in_folder, start_tcp_send_with_role,
};
use tokio::{runtime::Runtime, sync::oneshot, task::JoinHandle};
use windows_sys::{
    Win32::{
        Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM},
        Graphics::Gdi::{
            COLOR_WINDOW, COLOR_WINDOWTEXT, CreateFontW, DEFAULT_CHARSET, DEFAULT_PITCH,
            DeleteObject, FW_NORMAL, GetSysColor, GetSysColorBrush, HDC, HFONT, SetBkColor,
            SetTextColor, UpdateWindow,
        },
        System::{
            Diagnostics::Debug::Beep,
            LibraryLoader::GetModuleHandleW,
            SystemServices::{SS_ENDELLIPSIS, SS_NOPREFIX, SS_PATHELLIPSIS},
        },
        UI::{
            Controls::Dialogs::{
                CommDlgExtendedError, GetOpenFileNameW, GetSaveFileNameW, OFN_DONTADDTORECENT,
                OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_NOREADONLYRETURN,
                OFN_PATHMUSTEXIST, OPENFILENAMEW,
            },
            Controls::{
                BST_CHECKED, EM_LIMITTEXT, EM_SETREADONLY, EM_SETSEL, ICC_PROGRESS_CLASS,
                INITCOMMONCONTROLSEX, InitCommonControlsEx, PBM_SETPOS, PBM_SETRANGE32,
            },
            HiDpi::GetDpiForSystem,
            Input::KeyboardAndMouse::{EnableWindow, SetFocus},
            Shell::{DragAcceptFiles, DragFinish, DragQueryFileW, HDROP},
            WindowsAndMessaging::*,
        },
    },
    w,
};

const TITLE: &str = concat!("SwiftParcel ", env!("CARGO_PKG_VERSION"));
const SEND_TAB: u16 = 101;
const RECEIVE_TAB: u16 = 102;
const PICK: u16 = 103;
const RELAY: u16 = 104;
const START: u16 = 105;
const CLIPBOARD: u16 = 106;
const SAVE: u16 = 107;
const CANCEL: u16 = 108;
const TCP: u16 = 109;
const ADDRESS: u16 = 110;
const PORT: u16 = 111;
const TCP_LISTEN: u16 = 112;
const TCP_CONNECT: u16 = 113;
const LOOKUP_PUBLIC_IP: u16 = 114;
const COPY_PUBLIC_IP: u16 = 115;
const AUTO_CLOSE: u16 = 116;
const MUTE: u16 = 117;
const CONNECTED_TONE: &[(u32, u32)] = &[(880, 135)];
const FINISHED_TONE: &[(u32, u32)] = &[(659, 110), (784, 110), (1047, 200)];

enum Action {
    Button(u16),
    Drop(PathBuf),
    Close,
}

thread_local! { static ACTIONS: RefCell<Vec<Action>> = const { RefCell::new(Vec::new()) }; }

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Send,
    Receive,
}

pub fn run() -> Result<()> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .context("전송 서비스를 시작할 수 없습니다.")?;
    // These UI objects and the message pump stay on the main thread.
    unsafe {
        let instance = GetModuleHandleW(null());
        let controls = INITCOMMONCONTROLSEX {
            dwSize: size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_PROGRESS_CLASS,
        };
        ensure!(
            InitCommonControlsEx(&controls) != 0,
            "Windows 컨트롤을 초기화할 수 없습니다."
        );
        let class_name = w!("SwiftParcelMain");
        let class = WNDCLASSW {
            lpfnWndProc: Some(window_proc),
            hInstance: instance,
            lpszClassName: class_name,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            hIcon: LoadIconW(null_mut(), IDI_APPLICATION),
            hbrBackground: GetSysColorBrush(COLOR_WINDOW),
            ..Default::default()
        };
        ensure!(
            RegisterClassW(&class) != 0,
            "프로그램 창을 등록할 수 없습니다."
        );
        let dpi = GetDpiForSystem().max(96) as i32;
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: scale(680, dpi),
            bottom: scale(423, dpi),
        };
        let menu = options_menu()?;
        AdjustWindowRectEx(&mut rect, style, 1, WS_EX_CONTROLPARENT);
        let hwnd = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            class_name,
            wide(TITLE).as_ptr(),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            rect.right - rect.left,
            rect.bottom - rect.top,
            null_mut(),
            menu,
            instance,
            null(),
        );
        if hwnd.is_null() {
            DestroyMenu(menu);
            anyhow::bail!("프로그램 창을 열 수 없습니다.");
        }
        let mut app = App::new(hwnd, instance, dpi, runtime)?;
        app.layout();
        app.render();
        ensure!(
            SetTimer(hwnd, 1, 150, None) != 0,
            "화면 갱신을 시작할 수 없습니다."
        );
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        let mut message = MSG::default();
        loop {
            let received = GetMessageW(&mut message, null_mut(), 0, 0);
            ensure!(received >= 0, "Windows 메시지를 읽을 수 없습니다.");
            if received == 0 {
                break;
            }
            if IsDialogMessageW(hwnd, &message) == 0 {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
            for action in ACTIONS.take() {
                app.action(action);
            }
            app.poll();
        }
    }
    Ok(())
}

fn options_menu() -> Result<HMENU> {
    unsafe {
        let menu = CreateMenu();
        ensure!(!menu.is_null(), "옵션 메뉴를 만들 수 없습니다.");
        let options = CreatePopupMenu();
        if options.is_null()
            || AppendMenuW(
                options,
                MF_STRING,
                AUTO_CLOSE as usize,
                w!("완료 후 자동 종료"),
            ) == 0
            || AppendMenuW(options, MF_STRING, MUTE as usize, w!("음소거")) == 0
            || AppendMenuW(menu, MF_POPUP, options as usize, w!("옵션")) == 0
        {
            if !options.is_null() {
                DestroyMenu(options);
            }
            DestroyMenu(menu);
            anyhow::bail!("옵션 메뉴를 만들 수 없습니다.");
        }
        Ok(menu)
    }
}

unsafe extern "system" fn window_proc(hwnd: HWND, message: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match message {
        WM_COMMAND
            if (lp != 0 && (wp >> 16) as u16 == BN_CLICKED as u16)
                || (lp == 0 && (wp == AUTO_CLOSE as usize || wp == MUTE as usize)) =>
        {
            ACTIONS.with_borrow_mut(|queue| queue.push(Action::Button(wp as u16)));
            0
        }
        WM_DROPFILES => {
            // The shell owns the drop handle until DragFinish is called.
            let drop = wp as HDROP;
            unsafe {
                if DragQueryFileW(drop, u32::MAX, null_mut(), 0) == 1 {
                    let length = DragQueryFileW(drop, 0, null_mut(), 0);
                    if length != 0 && length < 32768 {
                        let mut buffer = vec![0; length as usize + 1];
                        let copied =
                            DragQueryFileW(drop, 0, buffer.as_mut_ptr(), buffer.len() as u32);
                        if copied == length {
                            let path =
                                PathBuf::from(OsString::from_wide(&buffer[..length as usize]));
                            ACTIONS.with_borrow_mut(|queue| queue.push(Action::Drop(path)));
                        }
                    }
                }
                DragFinish(drop);
            }
            0
        }
        WM_CLOSE => {
            ACTIONS.with_borrow_mut(|queue| queue.push(Action::Close));
            0
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => unsafe {
            let dc = wp as HDC;
            SetTextColor(dc, GetSysColor(COLOR_WINDOWTEXT));
            SetBkColor(dc, GetSysColor(COLOR_WINDOW));
            GetSysColorBrush(COLOR_WINDOW) as LRESULT
        },
        WM_DESTROY => {
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, message, wp, lp) },
    }
}

struct Widgets {
    send: HWND,
    receive: HWND,
    source: HWND,
    pick: HWND,
    tcp: HWND,
    tcp_listen: HWND,
    tcp_connect: HWND,
    public_ip: HWND,
    lookup_ip: HWND,
    copy_ip: HWND,
    address_label: HWND,
    address: HWND,
    port_label: HWND,
    port: HWND,
    relay: HWND,
    start: HWND,
    code_label: HWND,
    code: HWND,
    clipboard: HWND,
    file: HWND,
    file_size: HWND,
    destination: HWND,
    save: HWND,
    progress: HWND,
    bytes: HWND,
    rates: HWND,
    route: HWND,
    status: HWND,
    cancel: HWND,
}

struct App {
    hwnd: HWND,
    dpi: i32,
    font: HFONT,
    widgets: Widgets,
    runtime: Runtime,
    tab: Tab,
    tcp: bool,
    tcp_listen: Option<bool>,
    saved_inputs_path: Option<PathBuf>,
    saved_inputs: SavedInputs,
    ip_lookup: Option<oneshot::Receiver<Result<IpAddr>>>,
    public_ip_ready: bool,
    source: Option<PathBuf>,
    receive_folder: Option<PathBuf>,
    session: Option<Session>,
    state: Option<Snapshot>,
    status: Option<String>,
    displayed_code: Option<String>,
    closing: bool,
    cancelling: bool,
    auto_close: bool,
    muted: bool,
    close_after_sound: bool,
    connected_sound_played: bool,
    sound: Option<JoinHandle<()>>,
}

impl App {
    fn new(hwnd: HWND, instance: HINSTANCE, dpi: i32, runtime: Runtime) -> Result<Self> {
        let font = font(dpi);
        let control = |class: &str, text: &str, id, extra, rect: [i32; 4]| {
            widget(hwnd, instance, dpi, class, text, id, extra, rect, font)
        };
        let button =
            |text, id, rect| control("BUTTON", text, id, WS_TABSTOP | BS_PUSHBUTTON as u32, rect);
        let label = |text, rect| control("STATIC", text, 0, SS_NOPREFIX, rect);
        let send = button("파일 보내기", SEND_TAB, [20, 12, 120, 32])?;
        let receive = button("파일 받기", RECEIVE_TAB, [148, 12, 120, 32])?;
        let tcp = control(
            "BUTTON",
            "TCP 직접 연결",
            TCP,
            WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            [300, 12, 220, 32],
        )?;
        let tcp_listen = control(
            "BUTTON",
            "연결 대기",
            TCP_LISTEN,
            WS_TABSTOP | BS_RADIOBUTTON as u32,
            [0; 4],
        )?;
        let tcp_connect = control(
            "BUTTON",
            "상대에게 접속",
            TCP_CONNECT,
            WS_TABSTOP | BS_RADIOBUTTON as u32,
            [0; 4],
        )?;
        let lookup_ip = button("내 외부 IP 보기", LOOKUP_PUBLIC_IP, [0; 4])?;
        let public_ip = control(
            "EDIT",
            "",
            0,
            WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32 | ES_READONLY as u32,
            [0; 4],
        )?;
        let copy_ip = button("IP 복사", COPY_PUBLIC_IP, [0; 4])?;
        let saved_inputs_path = settings_path();
        let saved_inputs = saved_inputs_path
            .as_deref()
            .map(SavedInputs::load)
            .unwrap_or_default();
        let restored_source = saved_inputs.restored_source();
        let restored_receive_folder = saved_inputs.restored_receive_folder();
        let address_label = label("상대 주소", [0; 4])?;
        let address = control(
            "EDIT",
            &saved_inputs.address,
            ADDRESS,
            WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
            [0; 4],
        )?;
        let port_label = label("대기 포트", [0; 4])?;
        let port = control(
            "EDIT",
            &saved_inputs
                .port
                .map_or_else(String::new, |port| port.to_string()),
            PORT,
            WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32 | ES_NUMBER as u32,
            [0; 4],
        )?;
        let source = control("STATIC", "", 0, SS_NOPREFIX | SS_PATHELLIPSIS, [0; 4])?;
        let pick = button("파일 선택…", PICK, [0; 4])?;
        let relay = control(
            "BUTTON",
            "직접 연결이 어려우면 암호화된 중계 전송 허용",
            RELAY,
            WS_TABSTOP | BS_AUTOCHECKBOX as u32,
            [20, 91, 592, 32],
        )?;
        let code_label = label("연결코드", [0; 4])?;
        let code = control(
            "EDIT",
            "",
            0,
            WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL as u32,
            [0; 4],
        )?;
        let clipboard = button("복사", CLIPBOARD, [0; 4])?;
        let file = control(
            "STATIC",
            "",
            0,
            SS_NOPREFIX | SS_ENDELLIPSIS,
            [20, 218, 422, 26],
        )?;
        let file_size = label("", [468, 218, 192, 26])?;
        let destination = control(
            "STATIC",
            "",
            0,
            SS_NOPREFIX | SS_PATHELLIPSIS,
            [20, 150, 390, 26],
        )?;
        let save = button("저장 위치 선택 및 수신…", SAVE, [430, 145, 230, 33])?;
        let progress = control("msctls_progress32", "", 0, 0, [20, 251, 640, 17])?;
        let bytes = label("", [20, 279, 640, 24])?;
        let rates = label("", [20, 304, 640, 24])?;
        let route = label("", [20, 331, 640, 25])?;
        let status = label("", [20, 366, 418, 53])?;
        let start = button("연결코드 생성", START, [450, 372, 125, 34])?;
        let cancel = button("전송 취소", CANCEL, [583, 372, 77, 34])?;
        message(code, EM_LIMITTEXT, 4096, 0);
        message(address, EM_LIMITTEXT, 255, 0);
        message(port, EM_LIMITTEXT, 5, 0);
        message(progress, PBM_SETRANGE32, 0, 1000);
        Ok(Self {
            hwnd,
            dpi,
            font,
            widgets: Widgets {
                send,
                receive,
                source,
                pick,
                tcp,
                tcp_listen,
                tcp_connect,
                public_ip,
                lookup_ip,
                copy_ip,
                address_label,
                address,
                port_label,
                port,
                relay,
                start,
                code_label,
                code,
                clipboard,
                file,
                file_size,
                destination,
                save,
                progress,
                bytes,
                rates,
                route,
                status,
                cancel,
            },
            runtime,
            tab: Tab::Send,
            tcp: false,
            tcp_listen: None,
            saved_inputs_path,
            saved_inputs,
            ip_lookup: None,
            public_ip_ready: false,
            source: restored_source,
            receive_folder: restored_receive_folder,
            session: None,
            state: None,
            status: None,
            displayed_code: None,
            closing: false,
            cancelling: false,
            auto_close: false,
            muted: false,
            close_after_sound: false,
            connected_sound_played: false,
            sound: None,
        })
    }

    fn busy(&self) -> bool {
        self.session.is_some()
    }

    fn listening(&self) -> bool {
        self.tcp_listen.unwrap_or(self.tab == Tab::Receive)
    }

    fn action(&mut self, action: Action) {
        match action {
            Action::Close => {
                self.closing = true;
                if self.busy() {
                    self.cancel();
                } else {
                    self.close();
                }
            }
            _ if self.closing || self.close_after_sound => (),
            Action::Drop(path) if self.tab == Tab::Send && !self.busy() => self.select(path),
            Action::Button(id) => self.button(id),
            _ => (),
        }
    }

    fn button(&mut self, id: u16) {
        match id {
            AUTO_CLOSE | MUTE => {
                let enabled = if id == AUTO_CLOSE {
                    &mut self.auto_close
                } else {
                    &mut self.muted
                };
                *enabled = !*enabled;
                unsafe {
                    let options = GetSubMenu(GetMenu(self.hwnd), 0);
                    let check = if *enabled { MF_CHECKED } else { MF_UNCHECKED };
                    CheckMenuItem(options, u32::from(id), MF_BYCOMMAND | check);
                }
            }
            SEND_TAB if !self.busy() => self.switch(Tab::Send),
            RECEIVE_TAB if !self.busy() => self.switch(Tab::Receive),
            TCP if !self.busy() => {
                self.tcp = message(self.widgets.tcp, BM_GETCHECK, 0, 0) == BST_CHECKED as isize;
                self.state = None;
                self.status = None;
                self.layout();
                self.render();
            }
            TCP_LISTEN | TCP_CONNECT if self.tcp && !self.busy() => {
                self.tcp_listen = Some(id == TCP_LISTEN);
                self.state = None;
                self.status = None;
                self.layout();
                self.render();
            }
            LOOKUP_PUBLIC_IP if self.tcp && self.ip_lookup.is_none() => self.lookup_public_ip(),
            COPY_PUBLIC_IP if self.tcp && self.public_ip_ready => {
                copy_edit(self.widgets.public_ip);
                if !self.busy() {
                    self.set_status("외부 IP를 복사했습니다.".into());
                }
            }
            PICK if self.tab == Tab::Send && !self.busy() => match file_dialog(self.hwnd, None) {
                Ok(Some(path)) => self.select(path),
                Err(err) => self.set_status(err.to_string()),
                _ => (),
            },
            PICK if self.tcp && !self.busy() => match crate::folder_dialog::choose(self.hwnd) {
                Ok(Some(path)) => self.select(path),
                Err(err) => self.set_status(err.to_string()),
                _ => (),
            },
            START if !self.busy() => self.start(),
            START
                if matches!(
                    self.state.as_ref().map(|s| &s.phase),
                    Some(Phase::WaitingToConnect)
                ) && self.session.as_mut().is_some_and(Session::connect_now) =>
            {
                self.set_status("상대 PC에 TCP 접속을 시작합니다…".into());
            }
            CLIPBOARD if self.tab == Tab::Send && self.displayed_code.is_some() => {
                copy_edit(self.widgets.code);
                self.set_status(if self.tcp && !self.listening() {
                    "코드를 수신자에게 전달하세요. 수신자가 대기를 시작하면 연결하기를 누르세요."
                        .into()
                } else {
                    "연결코드를 복사했습니다. 신뢰하는 수신자에게 전달하세요.".into()
                });
            }
            CLIPBOARD if self.tab == Tab::Receive && !self.busy() => {
                unsafe {
                    SetFocus(self.widgets.code);
                }
                message(self.widgets.code, EM_SETSEL, 0, -1);
                message(self.widgets.code, WM_PASTE, 0, 0);
            }
            SAVE if !self.cancelling => self.save(),
            CANCEL if self.busy() => self.cancel(),
            CANCEL if matches!(self.state.as_ref().map(|s| &s.phase), Some(Phase::Finished)) => {
                self.close()
            }
            _ => (),
        }
    }

    fn switch(&mut self, tab: Tab) {
        self.tab = tab;
        self.state = None;
        self.status = None;
        set_text(self.widgets.code, "");
        self.displayed_code = None;
        self.layout();
        self.render();
        if tab == Tab::Receive {
            unsafe {
                SetFocus(match (self.tcp, self.listening()) {
                    (true, true) => self.widgets.port,
                    (true, false) => self.widgets.address,
                    _ => self.widgets.code,
                });
            }
        }
    }

    fn layout(&self) {
        let w = &self.widgets;
        let (selection_y, code_y, file_y) = match (self.tcp, self.tab) {
            (true, _) => (132, 172, 218),
            (false, Tab::Send) => (52, 132, 218),
            (false, Tab::Receive) => (52, 52, 110),
        };
        let (port_label_x, port_label_width, port_x) = if self.listening() {
            (20, 74, 101)
        } else {
            (490, 55, 552)
        };
        move_widget(w.source, self.dpi, [20, selection_y + 6, 496, 24]);
        move_widget(w.pick, self.dpi, [528, selection_y, 132, 32]);
        move_widget(w.code_label, self.dpi, [20, code_y + 6, 126, 24]);
        move_widget(w.code, self.dpi, [150, code_y, 366, 32]);
        move_widget(w.clipboard, self.dpi, [528, code_y, 132, 32]);
        move_widget(w.file, self.dpi, [20, file_y, 422, 26]);
        move_widget(w.file_size, self.dpi, [468, file_y, 192, 26]);
        move_widget(w.tcp_listen, self.dpi, [20, 52, 112, 32]);
        move_widget(w.tcp_connect, self.dpi, [138, 52, 137, 32]);
        move_widget(w.lookup_ip, self.dpi, [293, 52, 132, 32]);
        move_widget(w.public_ip, self.dpi, [432, 52, 155, 32]);
        move_widget(w.copy_ip, self.dpi, [594, 52, 66, 32]);
        move_widget(w.address_label, self.dpi, [20, 98, 76, 24]);
        move_widget(w.address, self.dpi, [101, 92, 371, 32]);
        move_widget(
            w.port_label,
            self.dpi,
            [port_label_x, 98, port_label_width, 24],
        );
        move_widget(w.port, self.dpi, [port_x, 92, 108, 32]);
    }

    fn select(&mut self, path: PathBuf) {
        match self.tab {
            Tab::Send if path.is_file() => self.source = Some(path.clone()),
            Tab::Receive if path.is_dir() => self.receive_folder = Some(path.clone()),
            Tab::Send => {
                self.set_status("보낼 파일 하나를 선택하세요.".into());
                return;
            }
            Tab::Receive => {
                self.set_status("받을 폴더를 선택하세요.".into());
                return;
            }
        }
        self.state = None;
        self.status = None;
        if let Some(settings) = &self.saved_inputs_path
            && SavedInputs::update(settings, |inputs| match self.tab {
                Tab::Send => inputs.source = Some(path),
                Tab::Receive => inputs.receive_folder = Some(path),
            })
            .is_err()
        {
            self.status = Some("선택한 경로를 설정 파일에 저장하지 못했습니다.".into());
        }
        self.render();
    }

    fn start(&mut self) {
        match self.open_session() {
            Ok(Some(session)) => {
                if self.tcp {
                    self.save_tcp_inputs();
                }
                if self.tab == Tab::Receive {
                    set_text(self.widgets.code, "");
                }
                self.state = Some(session.updates.borrow().clone());
                self.session = Some(session);
                self.status = None;
                self.cancelling = false;
                self.connected_sound_played = false;
                self.render();
            }
            Ok(None) => (),
            Err(error) => self.set_status(error.to_string()),
        }
    }

    fn open_session(&self) -> Result<Option<Session>> {
        let handle = self.runtime.handle();
        if self.tcp {
            let port: u16 = edit_text(self.widgets.port)
                .trim()
                .parse()
                .context("포트는 1에서 65535 사이의 숫자를 입력하세요.")?;
            let role = if self.listening() {
                TcpRole::Listen(port)
            } else {
                TcpRole::Connect {
                    address: edit_text(self.widgets.address),
                    port,
                }
            };
            return match self.tab {
                Tab::Send => self
                    .source
                    .clone()
                    .map(|source| start_tcp_send_with_role(handle, source, role))
                    .transpose(),
                Tab::Receive => start_tcp_receive_in_folder(
                    handle,
                    role,
                    &edit_text(self.widgets.code),
                    self.receive_folder
                        .clone()
                        .context("먼저 받을 폴더를 선택하세요.")?,
                )
                .map(Some),
            };
        }
        let session = match self.tab {
            Tab::Send => {
                let Some(source) = self.source.clone() else {
                    return Ok(None);
                };
                let selected =
                    message(self.widgets.relay, BM_GETCHECK, 0, 0) == BST_CHECKED as isize;
                start_send(
                    handle,
                    source,
                    if selected {
                        Mode::RelayAllowed
                    } else {
                        Mode::Direct
                    },
                )
            }
            Tab::Receive => {
                let code = edit_text(self.widgets.code);
                let relay = match code_mode(&code)? {
                    Mode::Direct => false,
                    Mode::RelayAllowed => {
                        if popup(
                            self.hwnd,
                            "중계 연결 허용",
                            "이 코드는 공용 중계 서버를 통해 직접 연결을 시도합니다. 직접 연결이 어려울 때 암호화된 파일을 중계하는 것도 허용하시겠습니까?",
                            MB_ICONQUESTION | MB_YESNO | MB_DEFBUTTON2,
                        ) != IDYES
                        {
                            return Ok(None);
                        }
                        true
                    }
                };
                start_receive(handle, &code, relay)?
            }
        };
        Ok(Some(session))
    }

    fn save(&mut self) {
        let Some(state) = self
            .state
            .as_ref()
            .filter(|s| s.phase == Phase::ChooseDestination)
        else {
            return;
        };
        let Some(offer) = &state.offer else {
            return;
        };
        let result = file_dialog(self.hwnd, Some(&offer.name));
        self.poll();
        let path = match result {
            Ok(Some(path)) => path,
            Ok(None) => return,
            Err(err) => {
                self.set_status(err.to_string());
                return;
            }
        };
        if path.symlink_metadata().is_ok() {
            self.set_status("같은 이름의 파일이 이미 있습니다. 다른 이름을 선택하세요.".into());
            return;
        }
        if let Some(session) = self.session.as_mut()
            && session.approve(path)
        {
            self.render();
        }
    }

    fn cancel(&mut self) {
        if let Some(session) = &self.session {
            session.cancel();
            self.cancelling = true;
            self.set_status("전송을 종료하고 있습니다…".into());
        }
    }

    fn save_tcp_inputs(&mut self) {
        let Some(path) = &self.saved_inputs_path else {
            return;
        };
        let inputs = self.saved_inputs.with_edits(
            &edit_text(self.widgets.address),
            &edit_text(self.widgets.port),
        );
        if inputs.save_changes(&self.saved_inputs, path).is_ok() {
            self.saved_inputs = inputs;
        }
    }

    fn close(&mut self) {
        self.save_tcp_inputs();
        unsafe {
            DestroyWindow(self.hwnd);
        }
    }

    fn lookup_public_ip(&mut self) {
        let (send, receive) = oneshot::channel();
        self.ip_lookup = Some(receive);
        self.public_ip_ready = false;
        if !self.busy() {
            self.status = None;
        }
        set_text(self.widgets.public_ip, "조회 중…");
        self.runtime.spawn(async move {
            let _ = send.send(crate::public_ip::lookup().await);
        });
        self.render();
    }

    fn poll_public_ip(&mut self) {
        let Some(lookup) = &mut self.ip_lookup else {
            return;
        };
        let result = match lookup.try_recv() {
            Ok(result) => result,
            Err(oneshot::error::TryRecvError::Empty) => return,
            Err(oneshot::error::TryRecvError::Closed) => {
                Err(anyhow::anyhow!("외부 IP 조회 작업이 종료되었습니다."))
            }
        };
        self.ip_lookup = None;
        self.public_ip_ready = result.is_ok();
        match result {
            Ok(ip) => set_text(self.widgets.public_ip, &ip.to_string()),
            Err(error) => {
                set_text(self.widgets.public_ip, "조회 실패");
                if !self.busy() && self.tcp {
                    self.status = Some(error.to_string());
                }
            }
        }
        self.render();
    }

    fn poll(&mut self) {
        if self.close_after_sound {
            if self.sound.as_ref().is_none_or(JoinHandle::is_finished) {
                self.close();
            }
            return;
        }
        self.poll_public_ip();
        let Some(session) = &mut self.session else {
            return;
        };
        let changed = session.updates.has_changed();
        if matches!(changed, Ok(false)) {
            return;
        }
        let mut snapshot = session.updates.borrow_and_update().clone();
        if changed.is_err() && !snapshot.phase.terminal() {
            snapshot.phase = Phase::Failed("전송 작업이 예기치 않게 종료되었습니다.".into());
            snapshot.code = None;
        }
        if snapshot.phase.terminal() {
            self.session = None;
            self.cancelling = false;
            if self.closing {
                self.close();
                return;
            }
        }
        let finished = snapshot.phase == Phase::Finished;
        let authenticated = snapshot.kind == ConnectionKind::TcpDirect
            || (snapshot.kind != ConnectionKind::Checking
                && matches!(
                    snapshot.phase,
                    Phase::WaitingForApproval
                        | Phase::ChooseDestination
                        | Phase::Transferring
                        | Phase::Verifying
                ));
        if !self.connected_sound_played && (authenticated || finished) {
            self.connected_sound_played = true;
            self.play_tones(CONNECTED_TONE);
        }
        if finished {
            self.play_tones(FINISHED_TONE);
            self.close_after_sound = self.auto_close;
        }
        self.status = None;
        self.state = Some(snapshot);
        self.render();
    }

    fn play_tones(&mut self, notes: &'static [(u32, u32)]) {
        if self.muted {
            return;
        }
        let previous = self.sound.take();
        self.sound = Some(self.runtime.spawn(async move {
            if let Some(previous) = previous {
                let _ = previous.await;
            }
            let _ = tokio::task::spawn_blocking(move || {
                for &(frequency, duration) in notes {
                    unsafe { Beep(frequency, duration) };
                }
            })
            .await;
        }));
    }

    fn set_status(&mut self, value: String) {
        self.status = Some(value);
        self.render();
    }

    fn render(&mut self) {
        let w = &self.widgets;
        let sending = self.tab == Tab::Send;
        let tcp_receive = self.tcp && !sending;
        let busy = self.busy() || self.close_after_sound;
        let snapshot = self.state.as_ref();
        let phase = snapshot.map(|s| &s.phase);
        let finished = matches!(phase, Some(Phase::Finished));
        let kind = snapshot.map_or(ConnectionKind::Checking, |s| s.kind);
        let listening = self.listening();
        let waiting_to_connect = matches!(phase, Some(Phase::WaitingToConnect));
        for widget in [w.source, w.pick] {
            visible(widget, sending || tcp_receive);
        }
        set_text(
            w.pick,
            if tcp_receive {
                "받을 폴더 선택…"
            } else {
                "파일 선택…"
            },
        );
        visible(w.relay, sending && !self.tcp);
        for widget in [w.address_label, w.address] {
            visible(widget, self.tcp && !listening);
        }
        for widget in [
            w.port_label,
            w.port,
            w.tcp_listen,
            w.tcp_connect,
            w.public_ip,
            w.lookup_ip,
            w.copy_ip,
        ] {
            visible(widget, self.tcp);
        }
        message(w.tcp_listen, BM_SETCHECK, usize::from(listening), 0);
        message(w.tcp_connect, BM_SETCHECK, usize::from(!listening), 0);
        set_text(w.port_label, if listening { "대기 포트" } else { "포트" });
        enable(w.send, !busy && !sending);
        enable(w.receive, !busy && sending);
        enable(w.tcp, !busy);
        enable(w.tcp_listen, !busy);
        enable(w.tcp_connect, !busy);
        enable(
            w.lookup_ip,
            self.ip_lookup.is_none() && !self.close_after_sound,
        );
        enable(w.public_ip, self.public_ip_ready);
        enable(w.copy_ip, self.public_ip_ready);
        enable(w.address, !busy);
        enable(w.port, !busy);
        enable(w.pick, !busy);
        enable(w.relay, !busy);
        enable(
            w.start,
            (!busy
                && (!sending || self.source.is_some())
                && (!tcp_receive || self.receive_folder.is_some()))
                || (waiting_to_connect
                    && !self.cancelling
                    && self.session.as_ref().is_some_and(Session::can_connect)),
        );
        enable(
            w.cancel,
            !self.close_after_sound && (finished || (busy && !self.cancelling)),
        );
        enable(w.code, !self.cancelling);
        message(w.code, EM_SETREADONLY, usize::from(sending || busy), 0);
        unsafe {
            DragAcceptFiles(self.hwnd, i32::from(sending && !busy));
        }
        set_text(
            w.start,
            if sending && !waiting_to_connect {
                "연결코드 생성"
            } else if self.tcp && listening {
                "대기 시작"
            } else {
                "연결하기"
            },
        );
        set_text(
            w.clipboard,
            if sending {
                "코드 복사"
            } else {
                "붙여넣기"
            },
        );
        set_text(
            w.code_label,
            if sending {
                "일회용 연결코드"
            } else {
                "받은 연결코드"
            },
        );
        if sending {
            let source = self.source.as_ref().map_or_else(
                || "보낼 파일 하나를 이 창에 놓으세요.".into(),
                |p| p.to_string_lossy(),
            );
            set_text(w.source, &source);
            let code = snapshot
                .and_then(|s| s.code.as_deref())
                .filter(|_| !self.cancelling);
            if code != self.displayed_code.as_deref() {
                set_text(w.code, code.unwrap_or_default());
                self.displayed_code = code.map(str::to_owned);
            }
        } else if tcp_receive {
            let folder = self.receive_folder.as_ref().map_or_else(
                || "받을 폴더를 선택하세요.".to_owned(),
                |path| format!("받을 폴더   {}", path.display()),
            );
            set_text(w.source, &folder);
        }
        enable(
            w.clipboard,
            if sending {
                self.displayed_code.is_some()
            } else {
                !busy
            },
        );
        let can_save =
            !self.tcp && matches!(phase, Some(Phase::ChooseDestination)) && !self.cancelling;
        let awaiting_save = can_save && !self.session.as_ref().is_some_and(Session::can_approve);
        set_text(w.cancel, if finished { "닫기" } else { "전송 취소" });
        visible(w.save, can_save);
        enable(w.save, can_save && !awaiting_save);
        set_text(
            w.save,
            if kind == ConnectionKind::Relay {
                "중계 수신 승인 및 저장…"
            } else {
                "저장 위치 선택 및 수신…"
            },
        );
        let file = snapshot.and_then(|s| s.offer.as_ref());
        set_text(
            w.file,
            &file.map_or_else(|| "파일   —".into(), |f| format!("파일   {}", f.name)),
        );
        set_text(
            w.file_size,
            &file
                .map(|f| format!("크기   {} B", f.size))
                .unwrap_or_default(),
        );
        if tcp_receive || sending {
            visible(w.destination, false);
        } else if let Some(path) = snapshot.and_then(|s| s.destination.as_ref()) {
            set_text(w.destination, &format!("저장 위치   {}", path.display()));
            visible(w.destination, true);
        } else {
            set_text(w.destination, "저장 위치   —");
            visible(w.destination, !sending);
        }
        let total = file.map_or(0, |f| f.size);
        let bytes = snapshot.map_or(0, |s| s.bytes);
        let percent = if matches!(phase, Some(Phase::Finished)) {
            100.0
        } else if total > 0 {
            bytes as f64 / total as f64 * 100.
        } else {
            0.
        };
        message(w.progress, PBM_SETPOS, (percent * 10.) as usize, 0);
        set_text(
            w.bytes,
            &format!(
                "전송량   {} / {}    ({percent:.1}%)",
                size(bytes),
                size(total)
            ),
        );
        let (current, average) = snapshot.map_or((0., 0.), |s| (s.current_speed, s.average_speed));
        let remaining = if matches!(phase, Some(Phase::Verifying | Phase::Finished)) {
            "0초".into()
        } else if current > 0. {
            duration((total.saturating_sub(bytes) as f64 / current).ceil() as u64)
        } else {
            "—".into()
        };
        set_text(
            w.rates,
            &format!(
                "현재   {:.1} MB/s       평균   {:.1} MB/s       예상 남은 시간   {remaining}",
                current / 1e6,
                average / 1e6
            ),
        );
        let route = match (phase, kind) {
            (Some(Phase::Failed(_)), ConnectionKind::Checking) if self.tcp => "TCP 직접 연결 실패",
            (Some(Phase::Failed(_)), ConnectionKind::Checking) => "연결 실패",
            (Some(Phase::Failed(_)), ConnectionKind::Direct) => {
                "연결 종료 · 마지막 경로 P2P 직접 연결"
            }
            (Some(Phase::Failed(_)), ConnectionKind::Relay) => "연결 종료 · 마지막 경로 중계 연결",
            (Some(Phase::Failed(_) | Phase::Cancelled), ConnectionKind::TcpDirect) => {
                "TCP 직접 연결 종료"
            }
            (Some(Phase::Cancelled), _) => "연결 종료",
            (_, ConnectionKind::TcpDirect) => "TCP 직접 연결 · TLS 1.3",
            (_, ConnectionKind::Direct) => "P2P 직접 연결",
            (_, ConnectionKind::Relay) => "중계 연결 · 종단간 암호화",
            (Some(Phase::WaitingForPeer), _) if self.tcp => "TCP 직접 연결 대기 중",
            (Some(Phase::WaitingToConnect), _) => "TCP 직접 연결 준비됨",
            (Some(_), _) if self.tcp => "TCP 직접 연결 시도 중",
            (Some(_), _) => "연결 시도 중",
            _ => "—",
        };
        set_text(w.route, &format!("연결 상태   {route}"));
        let status = match phase {
            _ if self.cancelling => "전송을 종료하고 있습니다…",
            _ if self.close_after_sound && self.muted => {
                "전송을 완료했습니다. 프로그램을 종료합니다."
            }
            _ if self.close_after_sound => "전송을 완료했습니다. 완료음이 끝나면 종료합니다.",
            _ if awaiting_save => "저장 위치를 확인하고 있습니다…",
            _ if self.status.is_some() => self.status.as_deref().unwrap_or_default(),
            Some(Phase::Connecting) if kind == ConnectionKind::TcpDirect => {
                "파일 정보를 확인하고 있습니다…"
            }
            Some(Phase::Connecting) => "연결을 준비하고 있습니다…",
            Some(Phase::WaitingForPeer) if !sending => {
                "송신자에게 대기를 시작했다고 알리세요. TCP 접속을 기다리고 있습니다."
            }
            Some(Phase::WaitingForPeer) => {
                "코드를 복사해서 수신자에게 전달하세요. 연결을 기다리고 있습니다."
            }
            Some(Phase::WaitingToConnect) => {
                "수신자에게 코드를 전달하세요. 수신자가 대기를 시작하면 연결하기를 누르세요."
            }
            Some(Phase::WaitingForApproval) if self.tcp => "수신 측에서 저장을 준비하고 있습니다.",
            Some(Phase::WaitingForApproval) => {
                "수신자가 파일 저장을 승인할 때까지 기다리고 있습니다."
            }
            Some(Phase::ChooseDestination) if kind == ConnectionKind::Relay => {
                "현재 공용 릴레이를 사용합니다. 중계 수신을 승인하면 파일이 저장됩니다."
            }
            Some(Phase::ChooseDestination) => "파일 정보를 확인하고 저장 위치를 선택하세요.",
            Some(Phase::Transferring) => {
                if sending {
                    "파일을 보내고 있습니다…"
                } else {
                    "파일을 받고 있습니다…"
                }
            }
            Some(Phase::Verifying) => {
                if sending {
                    "수신 측의 무결성 검증과 저장 확인을 기다리고 있습니다…"
                } else {
                    "무결성을 검증하고 파일을 저장하고 있습니다…"
                }
            }
            Some(Phase::Finished) => {
                if sending {
                    "전송이 완료되었습니다. 수신 측에서 저장을 확인했습니다."
                } else {
                    "수신이 완료되었습니다. 선택한 위치에 파일을 저장했습니다."
                }
            }
            Some(Phase::Cancelled) => "전송을 취소했습니다.",
            Some(Phase::Failed(error)) => error,
            None if sending && self.source.is_some() => "연결코드를 만들어 수신자에게 전달하세요.",
            None if sending => "파일을 선택하거나 이 창에 끌어 놓으세요.",
            None if tcp_receive && self.receive_folder.is_none() => {
                "연결 전에 받을 폴더를 선택하세요."
            }
            None if self.tcp && listening => {
                "대기 포트와 TCP 연결코드를 입력한 뒤 대기 시작을 누르세요."
            }
            None if self.tcp => "상대 주소와 포트를 입력하고 TCP 연결코드를 붙여넣으세요.",
            None => "받은 연결코드를 붙여넣고 연결하세요.",
        };
        set_text(w.status, status);
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.session.take();
        unsafe { DeleteObject(self.font) };
    }
}

fn scale(value: i32, dpi: i32) -> i32 {
    (value * dpi + 48) / 96
}

fn move_widget(hwnd: HWND, dpi: i32, rect: [i32; 4]) {
    let [x, y, width, height] = rect.map(|v| scale(v, dpi));
    unsafe {
        MoveWindow(hwnd, x, y, width, height, 1);
    }
}

fn font(dpi: i32) -> HFONT {
    unsafe {
        CreateFontW(
            -scale(15, dpi),
            0,
            0,
            0,
            FW_NORMAL as i32,
            0,
            0,
            0,
            u32::from(DEFAULT_CHARSET),
            0,
            0,
            0,
            u32::from(DEFAULT_PITCH),
            w!("Malgun Gothic"),
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn widget(
    parent: HWND,
    instance: HINSTANCE,
    dpi: i32,
    class: &str,
    text: &str,
    id: u16,
    style: u32,
    rect: [i32; 4],
    font: HFONT,
) -> Result<HWND> {
    let [x, y, width, height] = rect.map(|v| scale(v, dpi));
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            wide(class).as_ptr(),
            wide(text).as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            x,
            y,
            width,
            height,
            parent,
            id as usize as HMENU,
            instance,
            null(),
        )
    };
    ensure!(!hwnd.is_null(), "화면 컨트롤을 열 수 없습니다.");
    message(hwnd, WM_SETFONT, font as usize, 1);
    Ok(hwnd)
}

fn file_dialog(owner: HWND, suggested: Option<&str>) -> Result<Option<PathBuf>> {
    let mut file = vec![0u16; 32768];
    if let Some(name) = suggested {
        for (target, unit) in file.iter_mut().zip(name.encode_utf16()) {
            *target = unit;
        }
    }
    let filter = wide("모든 파일\0*.*\0");
    let saving = suggested.is_some();
    let mut dialog = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        hwndOwner: owner,
        lpstrFilter: filter.as_ptr(),
        nFilterIndex: 1,
        lpstrFile: file.as_mut_ptr(),
        nMaxFile: file.len() as u32,
        lpstrTitle: if saving {
            w!("받을 파일 저장 위치")
        } else {
            w!("보낼 파일 선택")
        },
        Flags: OFN_EXPLORER
            | OFN_NOCHANGEDIR
            | OFN_DONTADDTORECENT
            | OFN_PATHMUSTEXIST
            | if saving {
                OFN_NOREADONLYRETURN
            } else {
                OFN_FILEMUSTEXIST
            },
        ..Default::default()
    };
    let result = unsafe {
        if saving {
            GetSaveFileNameW(&mut dialog)
        } else {
            GetOpenFileNameW(&mut dialog)
        }
    };
    if result == 0 {
        ensure!(
            unsafe { CommDlgExtendedError() } == 0,
            "파일 선택 창을 열 수 없습니다."
        );
        return Ok(None);
    }
    let end = file
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(file.len());
    Ok(Some(PathBuf::from(OsString::from_wide(&file[..end]))))
}

fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    value.as_ref().encode_wide().chain([0]).collect()
}

fn set_text(hwnd: HWND, text: &str) {
    unsafe {
        SetWindowTextW(hwnd, wide(text).as_ptr());
    }
}

fn copy_edit(hwnd: HWND) {
    message(hwnd, EM_SETSEL, 0, -1);
    message(hwnd, WM_COPY, 0, 0);
    message(hwnd, EM_SETSEL, 0, 0);
}

fn edit_text(hwnd: HWND) -> String {
    let mut buffer = [0; 4097];
    let count =
        unsafe { GetWindowTextW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32) }.max(0) as usize;
    String::from_utf16_lossy(&buffer[..count])
}

fn message(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    unsafe { SendMessageW(hwnd, msg, wp, lp) }
}
fn enable(hwnd: HWND, value: bool) {
    unsafe {
        EnableWindow(hwnd, i32::from(value));
    }
}
fn visible(hwnd: HWND, value: bool) {
    unsafe {
        ShowWindow(hwnd, if value { SW_SHOW } else { SW_HIDE });
    }
}

fn size(bytes: u64) -> String {
    for (unit, factor) in [("TB", 1e12), ("GB", 1e9), ("MB", 1e6), ("KB", 1e3)] {
        if bytes as f64 >= factor {
            return format!("{:.2} {unit}", bytes as f64 / factor);
        }
    }
    format!("{bytes} B")
}

fn duration(seconds: u64) -> String {
    if seconds >= 3600 {
        format!("{}시간 {}분", seconds / 3600, seconds / 60 % 60)
    } else if seconds >= 60 {
        format!("{}분 {}초", seconds / 60, seconds % 60)
    } else {
        format!("{seconds}초")
    }
}

fn popup(owner: HWND, title: &str, text: &str, flags: MESSAGEBOX_STYLE) -> i32 {
    unsafe { MessageBoxW(owner, wide(text).as_ptr(), wide(title).as_ptr(), flags) }
}

pub fn startup_error(text: &str) {
    popup(null_mut(), TITLE, text, MB_ICONERROR | MB_OK);
}

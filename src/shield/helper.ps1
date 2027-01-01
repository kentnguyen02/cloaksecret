# Cloak Shield helper: the Windows-only part of the Clipboard Shield.
# It watches the clipboard (event driven, no polling), shows the tray icon and menu, and writes the
# clipboard when told to. It makes NO decisions and holds NO secrets beyond the text it is relaying:
# detection, vaulting, undo and reveal all live in the Node controller.
#
# Protocol: one JSON object per line. Helper -> controller on stdout, controller -> helper on stdin.
# Must run in a single-threaded apartment: clipboard access silently fails in MTA (found by the spike).
# Runs on PowerShell 7+ when the machine has it; the OS-inboxed 5.1 is the fallback floor
#.
param(
  [int]$MaxChars = 4194304,
  # SYSTEM card mode (isolation boundary fix 2026-11-22). Launched by the SYSTEM service
  # from the protected app copy, in the interactive session. This process never holds a
  # key: it shows the SAME hook-verified card and reports only {credId, secret, granted}
  # over the SYSTEM-only attest pipe. The one-time secret is its sole pipe credential.
  [switch]$SystemCard,
  [string]$CardSecret = '',
  [string]$CardCredId = '',
  [string]$AttestPipe = '',
  [string]$CardTheme = ''
)

$ProgressPreference = 'SilentlyContinue'  # no progress-record CLIXML noise on the stderr stream

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
# The confirm card is WPF/XAML: the WPF assemblies load BEFORE
# Add-Type compiles the C#, so both runtimes resolve the new references.
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml

# Add-Type strategy per runtime (Security architecture 2.0):
#   pwsh 7 on .NET 8/9 resolves the C# against every assembly already loaded in the session -
#   the WinForms + WPF loads above are enough, no reference list needed. pwsh on .NET 10
#   dropped that behavior: the tray resolver probes for it, and its fallback compiles the
#   C# against an explicit reference list (file paths for WPF and the WinForms facade chain).
#   Windows PowerShell 5.1 (the floor) resolves only its default set - WinForms, Drawing
#   and WPF must be named explicitly. The C# uses NO serializer assembly (MiniJson, in-source)
#   and NO `lock` keyword (.NET 10's explicit-list compile cannot bind its required members),
#   so all runtimes compile the exact same source.
$cs = @'
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

// The confirm card is WPF/XAML. Aliases only: the plain WPF names
// would collide with System.Drawing (Color, LinearGradientBrush) and WinForms (KeyEventArgs).
using Wpf = System.Windows;
using WpfControls = System.Windows.Controls;
using WpfInput = System.Windows.Input;
using WpfMarkup = System.Windows.Markup;
using WpfMedia = System.Windows.Media;
using WpfThread = System.Windows.Threading;

// Dark tray menu (owner ask 2026-11-20): the stock WinForms renderer paints a light menu and
// draws a focus/selection rectangle on the disabled header item - the faint empty box seen in
// pic 3. The custom color table + two overrides keep the surface flat dark and suppress that
// frame. Submenus get the SAME renderer explicitly (a ToolStripDropDown does not inherit it).
class CloakDarkColors : ProfessionalColorTable
{
    public override Color MenuStripGradientBegin { get { return Color.FromArgb(30, 30, 32); } }
    public override Color MenuStripGradientEnd { get { return Color.FromArgb(30, 30, 32); } }
    public override Color ToolStripDropDownBackground { get { return Color.FromArgb(30, 30, 32); } }
    public override Color ImageMarginGradientBegin { get { return Color.FromArgb(30, 30, 32); } }
    public override Color ImageMarginGradientMiddle { get { return Color.FromArgb(30, 30, 32); } }
    public override Color ImageMarginGradientEnd { get { return Color.FromArgb(30, 30, 32); } }
    public override Color MenuItemSelected { get { return Color.FromArgb(58, 58, 62); } }
    public override Color MenuItemSelectedGradientBegin { get { return Color.FromArgb(58, 58, 62); } }
    public override Color MenuItemSelectedGradientEnd { get { return Color.FromArgb(58, 58, 62); } }
    public override Color MenuItemPressedGradientBegin { get { return Color.FromArgb(58, 58, 62); } }
    public override Color MenuItemPressedGradientEnd { get { return Color.FromArgb(58, 58, 62); } }
    public override Color MenuBorder { get { return Color.FromArgb(72, 72, 76); } }
    public override Color SeparatorDark { get { return Color.FromArgb(72, 72, 76); } }
    public override Color SeparatorLight { get { return Color.FromArgb(40, 40, 42); } }
    public override Color CheckBackground { get { return Color.FromArgb(30, 30, 32); } }
    public override Color CheckSelectedBackground { get { return Color.FromArgb(58, 58, 62); } }
}

class CloakDarkRenderer : ToolStripProfessionalRenderer
{
    public CloakDarkRenderer() : base(new CloakDarkColors()) { }
    protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
    {
        // The disabled header is a label, not a control: never draw a hover/focus frame on it.
        if (!e.Item.Enabled) return;
        base.OnRenderMenuItemBackground(e);
    }
    protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
    {
        if (!e.Item.Enabled)
        {
            // A readable grey, not the system's disabled-on-light tone (that was the
            // "invisible" header). Draw explicitly so the color table cannot override it.
            TextRenderer.DrawText(e.Graphics, e.Text, e.Item.Font, e.TextRectangle,
                Color.FromArgb(190, 190, 196),
                TextFormatFlags.VerticalCenter | TextFormatFlags.Left);
            return;
        }
        e.TextColor = Color.FromArgb(238, 238, 240);
        base.OnRenderItemText(e);
    }
}

public class CloakShieldHost : Form
{
    [DllImport("user32.dll", SetLastError = true)] static extern bool AddClipboardFormatListener(IntPtr hwnd);
    [DllImport("user32.dll", SetLastError = true)] static extern bool RemoveClipboardFormatListener(IntPtr hwnd);
    [DllImport("user32.dll")] static extern uint GetClipboardSequenceNumber();
    const int WM_CLIPBOARDUPDATE = 0x031D;
    static readonly IntPtr HWND_MESSAGE = new IntPtr(-3);
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr SetParent(IntPtr child, IntPtr parent);

    // Exposure lock: swallows Ctrl+V globally while a raw value sits on the clipboard.
    // WH_KEYBOARD_LL works in this thread because Application.Run keeps it pumping.
    const int WH_KEYBOARD_LL = 13;
    const int WM_KEYDOWN = 0x0100, WM_SYSKEYDOWN = 0x0104;
    const int VK_CONTROL = 0x11, VK_LCONTROL = 0xA2, VK_RCONTROL = 0xA3, VK_C = 0x43, VK_V = 0x56;
    const int VK_SHIFT = 0x10, VK_X = 0x58, VK_INSERT = 0x2D;
    const int WM_KEYUP = 0x0101;
    delegate IntPtr LowLevelKeyboardProc(int nCode, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll", SetLastError = true)] static extern IntPtr SetWindowsHookEx(int idHook, LowLevelKeyboardProc lpfn, IntPtr hMod, uint dwThreadId);
    [DllImport("user32.dll", SetLastError = true)] static extern bool UnhookWindowsHookEx(IntPtr hhk);
    [DllImport("user32.dll")] static extern IntPtr CallNextHookEx(IntPtr hhk, int nCode, IntPtr wParam, IntPtr lParam);
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr GetModuleHandle(string lpModuleName);
    [DllImport("user32.dll", SetLastError = true)] static extern short GetAsyncKeyState(int vKey);
    [DllImport("user32.dll")] static extern IntPtr WindowFromPoint(Point p);
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sa, uint creation, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool WriteFile(IntPtr h, byte[] buf, uint len, out uint written, IntPtr overlapped);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    // ---- SYSTEM card input: Raw Input (RIDEV_INPUTSINK) is focus-independent --------------
    // The cross-session SYSTEM WPF window does not reliably take keyboard focus, so the
    // focused PreviewKeyDown / MouseLeftButtonDown handlers starve (dead Enter/arrows/click).
    // Raw input registered with INPUTSINK is delivered to this window by the kernel REGARDLESS
    // of foreground/activation, so the card reads the human's physical keys/clicks straight
    // from the HID pipeline. hDevice != 0 marks real hardware (SendInput yields hDevice == 0);
    // UIPI keeps same-user scripts out of the SYSTEM window entirely. The human gate, on the
    // SYSTEM side of the boundary.
    [StructLayout(LayoutKind.Sequential)] struct RAWINPUTDEVICE { public ushort usUsagePage, usUsage; public uint dwFlags; public IntPtr hwndTarget; }
    [StructLayout(LayoutKind.Sequential)] struct RAWINPUTHEADER { public uint dwType, dwSize; public IntPtr hDevice, wParam; }
    [StructLayout(LayoutKind.Sequential)] struct POINT { public int X, Y; }
    const uint RIDEV_INPUTSINK = 0x0100, RID_INPUT = 0x1003;
    const uint RIM_TYPEMOUSE = 0, RIM_TYPEKEYBOARD = 1;
    const int WM_INPUT = 0x00FF;
    [DllImport("user32.dll", SetLastError = true)] static extern bool RegisterRawInputDevices(RAWINPUTDEVICE[] devices, uint num, uint size);
    [DllImport("user32.dll", SetLastError = true)] static extern uint GetRawInputData(IntPtr hRawInput, uint command, IntPtr data, ref uint size, uint headerSize);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr hwnd, int cmd);
    [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr hwnd, IntPtr after, int x, int y, int cx, int cy, uint flags);
    [DllImport("user32.dll")] static extern bool GetCursorPos(out POINT pt);
    // Local-only black box (no key material, no network): lets the owner see what the card
    // actually received. The destination is the CARD'S OWN profile, %LOCALAPPDATA%\Cloak
    // (audit 2026-11-28 F06-4): for the SYSTEM card that profile is the systemprofile, which
    // no other local account can read or create entries in - unlike C:\Users\Public, whose
    // measured DACL grants INTERACTIVE:(RX,WD,AD), so any local account could pre-create the
    // file at that fixed path before the card ever ran.
    const long CardDiagMaxBytes = 262144;
    static string cardDiagPath = null;
    static string ResolveCardDiagPath()
    {
        try
        {
            string root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(root)) return null;
            return Path.Combine(Path.Combine(root, "Cloak"), "cloak-card-diag.log");
        }
        catch { return null; }
    }
    // Append-only with a cap (F07-7): past CardDiagMaxBytes the live file becomes .old (one
    // generation, replaced on the next roll) and a fresh file starts, so a debug path that is
    // always on in production cannot grow without limit.
    static void CardDiag(string line)
    {
        try
        {
            if (cardDiagPath == null) cardDiagPath = ResolveCardDiagPath();
            if (string.IsNullOrEmpty(cardDiagPath)) return;
            string dir = Path.GetDirectoryName(cardDiagPath);
            if (!string.IsNullOrEmpty(dir) && !Directory.Exists(dir)) Directory.CreateDirectory(dir);
            if (File.Exists(cardDiagPath) && new FileInfo(cardDiagPath).Length > CardDiagMaxBytes)
            {
                string prev = cardDiagPath + ".old";
                if (File.Exists(prev)) File.Delete(prev);
                File.Move(cardDiagPath, prev);
            }
            File.AppendAllText(cardDiagPath, DateTime.Now.ToString("HH:mm:ss.fff") + " " + line + "\r\n");
        }
        catch { }
    }
    // Set only for the SYSTEM card. Its Send() goes to the attest pipe instead of stdout.
    static bool systemCardMode = false;
    static string systemSecret = null, systemCredId = null, systemPipe = null;
    static CloakShieldHost self;
    static IntPtr hookId = IntPtr.Zero;
    // 0 = off, 1 = locked (a PHYSICAL Ctrl+V still passes - design b 2026-11-15; an
    // INJECTED one is swallowed). The old mode 2 ("one free pass") is gone: its free pass
    // did not check the injected flag, so a machine paste could ride it.
    static int pasteLockMode = 0;
    // T3 rewind proof (owner design 2026-11-15): the tick of the last PHYSICAL Ctrl+C.
    // Injected keystrokes (LLKHF_INJECTED) never stamp it, so the Shield's "copy it again
    // to get your original back" honors only a human's hand - a script copying a secret
    // twice can never read the raw back through the rewind.
    static int lastPhysCopyTick = int.MinValue;
    // Reveal confirm dialog (owner design 2026-11-13): while the card is open the hooks
    // record whether any input was PHYSICAL (clean) or synthesized (injected).
    static bool dialogArmed = false;
    static bool dialogSawCleanKey = false;
    static bool dialogSawInjectedKey = false;
    // 2026-11-15 skinned card: mouse proof too. A PHYSICAL click counts as human proof
    // (Windows flags synthesized mouse input exactly like keystrokes), so the card's
    // Confirm button works for mouse hands without weakening the no-automation rule.
    static bool dialogSawCleanMouse = false;
    static bool dialogSawInjectedMouse = false;
    // P1 audit: only input that could ANSWER the card voids its proof - the answer keys
    // (Enter, Esc, Tab, Space, arrows) and clicks on the card's own window (dialogHwnd,
    // set while the card is up). Ordinary synthetic noise elsewhere does not count.
    static readonly HashSet<int> dialogAnswerKeys = new HashSet<int> { 0x0D, 0x1B, 0x09, 0x20, 0x25, 0x26, 0x27, 0x28 };
    static IntPtr dialogHwnd = IntPtr.Zero;
    // Card selection state is shared by the WPF handlers and the SYSTEM raw-input hook so
    // both paths drive the same highlight (0 = Confirm, 1 = Next time).
    static int selected = 0;
    static Action cardRender;
    // Item 5 (2026-11-22): a POSTED WM_KEYDOWN/WM_LBUTTONDOWN reaches the WPF handlers
    // WITHOUT passing the low-level hooks (proven against the real card). The hooks are the
    // only physical-input witness, so a card answer is accepted only when it correlates to
    // a fresh hook-observed event for the SAME key/click. The card also returns a per-request
    // nonce, emitted only for a verified answer — never a Shield-lifetime approval token.
    static int dialogPhysKeyVk = 0, dialogPhysKeyAt = 0;
    static int dialogPhysClickAt = 0;
    static string dialogProofNonce = null;
    const int DIALOG_PHYS_WINDOW_MS = 500;
    static bool DialogPhysAnswer(int vk)
    {
        // The SYSTEM card runs at system integrity in the user session. UIPI already stops a
        // same-user agent from posting input to it, so the hook witness is unnecessary there
        // and, when the hook cannot install in the managed host, starves every real key.
        // Accept directly in that mode; keep the physical gate for the inline owner card.
        if (systemCardMode) return true;
        if (dialogPhysKeyVk != vk) return false;
        if (unchecked(Environment.TickCount - dialogPhysKeyAt) > DIALOG_PHYS_WINDOW_MS) { dialogPhysKeyVk = 0; return false; }
        dialogPhysKeyVk = 0; // one physical press answers exactly one card action
        return true;
    }
    static bool DialogPhysClick()
    {
        // Same boundary for the two segment buttons on the SYSTEM card.
        if (systemCardMode) return true;
        if (unchecked(Environment.TickCount - dialogPhysClickAt) > DIALOG_PHYS_WINDOW_MS) { dialogPhysClickAt = 0; return false; }
        dialogPhysClickAt = 0;
        return true;
    }
    const int WH_MOUSE_LL = 14;
    const int WM_LBUTTONDOWN = 0x0201, WM_RBUTTONDOWN = 0x0204, WM_MBUTTONDOWN = 0x0207, WM_XBUTTONDOWN = 0x020B;
    static readonly LowLevelKeyboardProc hookProc = HookProc;
    // The mouse hook rides the SAME delegate shape (int, IntPtr, IntPtr) - one user32
    // import serves both hooks; the delegate's name is just a managed wrapper type.
    static readonly LowLevelKeyboardProc mouseHookProc = MouseHookProc;
    static IntPtr mouseHookId = IntPtr.Zero;

    readonly object outLock = new object();
    readonly StreamWriter stdout = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false)) { AutoFlush = true };
    readonly NotifyIcon tray = new NotifyIcon();
    readonly ContextMenuStrip menu = new ContextMenuStrip();
    // Set the dark renderer ONCE here. The old code rebuilt items on every frame but never
    // re-created the strip; setting it in BuildMenu was redundant work. Submenus get it too.
    readonly ToolStripProfessionalRenderer darkRenderer = new CloakDarkRenderer();
    readonly int maxChars;
    uint ownSeq = 0;
    uint lastSeq = 0;
    string mode = "on";
    bool quitting = false;
    Icon iconOn, iconDown;

    public CloakShieldHost(int maxChars) : this(maxChars, false) { }

    public CloakShieldHost(int maxChars, bool systemCard)
    {
        if (self != null) throw new Exception("helper already running");
        self = this;
        this.maxChars = maxChars;
        if (systemCard)
        {
            // No tray, no menu, no clipboard listener, no stdin loop: only the card.
            // The SYSTEM card is a one-shot process and installs NO input hooks. UIPI is its
            // human boundary (a same-user agent cannot post to a SYSTEM-integrity window), so
            // the hook witness is redundant here - and a low-level hook that fails to install
            // or pump in the cross-session managed host is exactly what starved the card of
            // real input before. No hooks, nothing to starve.
            CreateHandle();
            return;
        }
        ShowInTaskbar = false;
        FormBorderStyle = FormBorderStyle.None;
        WindowState = FormWindowState.Minimized;
        Opacity = 0;
        iconOn = MakeIcon(Color.FromArgb(34, 160, 90));
        iconDown = MakeIcon(Color.FromArgb(200, 40, 40));
        tray.Icon = iconOn;
        tray.Text = "CredLoop Shield";
        tray.ContextMenuStrip = menu;
        menu.Renderer = darkRenderer;
        menu.BackColor = Color.FromArgb(30, 30, 32);
        menu.ForeColor = Color.FromArgb(238, 238, 240);
        tray.Visible = true;
        // The first frame: no mode known yet (decoy until the Shield's menu frame says
        // otherwise), no update status known. Named state instead of positional booleans.
        BuildMenu(new Dictionary<string, object>());
        // B (owner hit 2026-11-18): the rewind proof needs a FRESH physical-copy stamp at the
        // moment of an ordinary copy, but both hooks used to exist only while a paste-lock or
        // a confirm card was open - so an ordinary copy had no proof at all and "copy it
        // again to undo" was dead on arrival (even a physical Ctrl+C went unstamped). Install
        // both hooks for the helper's lifetime: they are pure observers (the keyboard hook
        // swallows only while pasteLockMode is armed, the mouse hook never swallows), so
        // nothing about the daily flow changes; SetPasteLock and the card only flip modes.
        InstallPasteHook();
        InstallMouseHook();
        CreateHandle(); // the form is never shown, so force the window the clipboard listener needs
    }

    protected override void SetVisibleCore(bool value) { base.SetVisibleCore(false); }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        if (systemCardMode) return; // one-shot card: no listener, no command thread, no ready line
        if (!AddClipboardFormatListener(Handle)) Send(new Dictionary<string, object> { { "t", "err" }, { "msg", "AddClipboardFormatListener failed: " + Marshal.GetLastWin32Error() } });
        var t = new Thread(ReadCommands) { IsBackground = true };
        t.Start();
        Send(new Dictionary<string, object> { { "t", "ready" } });
    }

    [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr icon);

    static Icon MakeIcon(Color c)
    {
        using (var bmp = new Bitmap(32, 32))
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);
            using (var loop = new GraphicsPath())
            using (var pen = new Pen(c, 4))
            {
                pen.LineJoin = LineJoin.Round;
                loop.AddLine(6, 9, 10, 9);
                loop.AddLine(10, 9, 22, 23);
                loop.AddLine(22, 23, 26, 23);
                loop.AddArc(22, 15, 8, 8, 90, -90);
                loop.AddArc(22, 9, 8, 8, 0, -90);
                loop.AddLine(26, 9, 22, 9);
                loop.AddLine(22, 9, 10, 23);
                loop.AddLine(10, 23, 6, 23);
                loop.AddArc(2, 15, 8, 8, 90, 90);
                loop.AddArc(2, 9, 8, 8, 180, 90);
                loop.CloseFigure();
                g.DrawPath(pen, loop);
            }
            IntPtr handle = bmp.GetHicon();
            try { using (var icon = Icon.FromHandle(handle)) return (Icon)icon.Clone(); }
            finally { DestroyIcon(handle); }
        }
    }

    static IntPtr HookProc(int nCode, IntPtr wParam, IntPtr lParam)
    {
        try
        {
            if (nCode >= 0 && (wParam == (IntPtr)WM_KEYDOWN || wParam == (IntPtr)WM_SYSKEYDOWN))
            {
                int vk = Marshal.ReadInt32(lParam);
                // KBDLLHOOKSTRUCT: vkCode(4), scanCode(4), flags(4). LLKHF_INJECTED is 0x10 -
                // Windows flags synthesized keystrokes so a replaying script can be seen.
                uint kflags = (uint)Marshal.ReadInt32(lParam, 8);
                bool injected = (kflags & 0x10) != 0;
                if (dialogArmed)
                {
                    // P1 audit: ANY injected keystroke used to void the card forever, so a
                    // background app sending routine synthesized keys was a trivial DoS on
                    // the human gate. Only injected input that can ANSWER the card - the
                    // card's own answer keys (Enter, Esc, Tab, Space, arrows) - sets the
                    // injected flag now; synthetic noise elsewhere does not.
                    if (injected) { if (dialogAnswerKeys.Contains(vk)) dialogSawInjectedKey = true; }
                    else {
                        // P2 audit: a clean key elsewhere is no witness for the card. only while
                        // the card owns the foreground can a physical press answer it.
                        if (dialogHwnd != IntPtr.Zero && GetForegroundWindow() == dialogHwnd) {
                            dialogSawCleanKey = true;
                            if (dialogAnswerKeys.Contains(vk)) { dialogPhysKeyVk = vk; dialogPhysKeyAt = Environment.TickCount; }
                        }
                    }
                }
                if (!injected && vk == VK_C && (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0)
                {
                    lastPhysCopyTick = Environment.TickCount; // proven-physical copy stamp (rewind proof)
                }
                // P1 audit: the lock covered ONLY Ctrl+V - an injected Shift+Insert (the other
                // universal paste binding) walked straight past it while the raw key sat on
                // the clipboard, so "machine pastes are blocked" was false in that window.
                bool pasteChord = (vk == VK_V && (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0)
                               || (vk == VK_INSERT && (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0);
                if (pasteLockMode != 0 && pasteChord)
                {
                    // Design b (owner 2026-11-15): a PHYSICAL paste passes - the raw on the
                    // clipboard is there by the owner's own hand, and the lock stays armed so
                    // machine pastes remain blocked. An INJECTED paste is always swallowed
                    // (the old allow-once free pass let an injected paste through - closed).
                    if (injected) return new IntPtr(1);
                    self.Send(new Dictionary<string, object> { { "t", "physPaste" } });
                }
            }
        }
        catch (Exception) { }
        return CallNextHookEx(hookId, nCode, wParam, lParam);
    }

    // The card's click proof: button-DOWN mouse messages only - a cursor MOVE is not a
    // decision. MSLLHOOKSTRUCT: pt(8 bytes), mouseData(4), flags(4) at offset 12;
    // LLMHF_INJECTED is 0x1, flagged by Windows exactly like the keyboard's LLKHF_INJECTED.
    static IntPtr MouseHookProc(int nCode, IntPtr wParam, IntPtr lParam)
    {
        try
        {
            if (nCode >= 0)
            {
                int msg = (int)wParam;
                if (msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN || msg == WM_MBUTTONDOWN || msg == WM_XBUTTONDOWN)
                {
                    uint mflags = (uint)Marshal.ReadInt32(lParam, 12);
                    bool injected = (mflags & 0x1) != 0;
                    // P2 audit: ANY clean button-down used to stamp the rewind proof - a
                    // machine copy landing within 2 s of an unrelated human click (a game,
                    // any menu) qualified for rewind/grace. Stamp only inside a real
                    // copy/paste chord context: Ctrl held together with C, X or V at the
                    // click. The keyboard hook stamps the chord itself; context-menu copies
                    // (no chord) no longer stamp - the rewind then asks for an actual
                    // Ctrl+C re-copy, which is the proof it was designed around.
                    bool copyChord = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0
                        && ((GetAsyncKeyState(VK_C) & 0x8000) != 0 || (GetAsyncKeyState(VK_X) & 0x8000) != 0 || (GetAsyncKeyState(VK_V) & 0x8000) != 0);
                    if (!injected && copyChord) lastPhysCopyTick = Environment.TickCount;
                    if (dialogArmed)
                    {
                        // P1 audit: an injected click ANYWHERE used to void the card. Only a
                        // click on the card's own window can answer it, so only that counts
                        // against the proof; synthesized clicks elsewhere (auto-clickers,
                        // games) no longer deny every confirm.
                        if (injected)
                        {
                            if (dialogHwnd != IntPtr.Zero)
                            {
                                int mx = Marshal.ReadInt32(lParam, 0), my = Marshal.ReadInt32(lParam, 4);
                                if (WindowFromPoint(new Point(mx, my)) == dialogHwnd) dialogSawInjectedMouse = true;
                            }
                        }
                        else {
                            // P2 audit: the witness is the CARD's click, never a click elsewhere.
                            if (dialogHwnd != IntPtr.Zero)
                            {
                                int mx = Marshal.ReadInt32(lParam, 0), my = Marshal.ReadInt32(lParam, 4);
                                if (WindowFromPoint(new Point(mx, my)) == dialogHwnd)
                                {
                                    dialogSawCleanMouse = true;
                                    dialogPhysClickAt = Environment.TickCount; // a clean click ON the card is a physical witness
                                }
                            }
                        }
                    }
                }
            }
        }
        catch (Exception) { }
        return CallNextHookEx(mouseHookId, nCode, wParam, lParam);
    }

    void InstallPasteHook()
    {
        if (hookId != IntPtr.Zero) return;
        try
        {
            hookId = SetWindowsHookEx(WH_KEYBOARD_LL, hookProc, GetModuleHandle(null), 0);
        }
        catch (Exception) { hookId = IntPtr.Zero; }
    }

    void RemovePasteHook()
    {
        if (hookId == IntPtr.Zero) return;
        try { UnhookWindowsHookEx(hookId); } catch (Exception) { }
        hookId = IntPtr.Zero;
    }

    void InstallMouseHook()
    {
        if (mouseHookId != IntPtr.Zero) return;
        try { mouseHookId = SetWindowsHookEx(WH_MOUSE_LL, mouseHookProc, GetModuleHandle(null), 0); }
        catch (Exception) { mouseHookId = IntPtr.Zero; }
    }

    void RemoveMouseHook()
    {
        if (mouseHookId == IntPtr.Zero) return;
        try { UnhookWindowsHookEx(mouseHookId); } catch (Exception) { }
        mouseHookId = IntPtr.Zero;
    }

    void SetPasteLock(string mode, long reqId)
    {
        if (mode == "on")
        {
            pasteLockMode = 1;
            InstallPasteHook();
            Send(new Dictionary<string, object> { { "t", "pasteLock" }, { "ok", hookId != IntPtr.Zero }, { "mode", mode } });
        }
        else
        {
            pasteLockMode = 0; // the hook STAYS installed (B: observers live for the helper's lifetime) - disarming only stops the Ctrl+V swallow
            Send(new Dictionary<string, object> { { "t", "pasteLock" }, { "ok", true }, { "mode", "off" } });
        }
    }

    // ---- Skinned confirm card (owner design 2026-11-15, craft pass) ---------------------------
    // The popup wears the dashboard's OWN skin (src/composer/style.css token layer). The
    // helper has no CSS engine - it is a zero-dependency WinForms process - so the tokens
    // are mirrored as literal colors and the card is HAND-PAINTED with the app's energy:
    // warm corner washes, soft-extruded edges (lit top-left, shaded bottom-right), the
    // clay gradient button with inset lights and a real drop glow, anti-aliased 20 px
    // corners. Theme rides the confirm command; with none the card follows the OS theme.
    static bool systemAppsDark = false;
    public static void SetSystemTheme(bool appsDark) { systemAppsDark = appsDark; }

    // #FFRRGGBB hex (XAML Color string) and its alpha variant (#AARRGGBB).
    static string Hex(System.Drawing.Color c)
    {
        return string.Format("#FF{0:X2}{1:X2}{2:X2}", c.R, c.G, c.B);
    }
    static string Rgba(int a, System.Drawing.Color c)
    {
        return string.Format("#{0:X2}{1:X2}{2:X2}{3:X2}", a, c.R, c.G, c.B);
    }

    // The card as ONE XAML string, palette-injected per show. XamlReader parses it at runtime
    // (no compiled XAML, no new file, no build step); PresentationFramework ships with .NET
    // Framework, so the 5.1 floor and pwsh 7 build the exact same window. Title and body text
    // are set in CODE after the parse (never interpolated into the XAML), so nothing
    // user-shaped ever needs XML escaping. All attributes are single-quoted so the markup
    // lives in a C# verbatim string without doubled quotes.
    internal static string BuildConfirmXaml(bool dark)
    {
        // Token palette (mirror of style.css; value-swaps only, exactly like the css).
        Color panelBg, lineCol, inkCol, mutedCol, dimCol, accentFrom, accentTo, softBg, softLine, focusRing, secondaryText;
        if (dark)
        {
            panelBg = Color.FromArgb(10, 23, 44);        // --panel-deep #0a172c
            lineCol = Color.FromArgb(30, 50, 82);        // --line 0.18 blended over the panel
            inkCol = Color.FromArgb(219, 231, 251);      // --ink #dbe7fb
            mutedCol = Color.FromArgb(138, 160, 194);    // --muted #8aa0c2
            dimCol = Color.FromArgb(100, 120, 154);      // --dim #64789a
            accentFrom = Color.FromArgb(91, 155, 255);   // --clay-primary #5b9bff
            accentTo = Color.FromArgb(42, 95, 208);      //              -> #2a5fd0
            softBg = Color.FromArgb(21, 42, 78);         // --accent-soft 0.16 blended
            softLine = Color.FromArgb(40, 76, 139);      // --accent-line 0.45 blended
            focusRing = Color.FromArgb(156, 194, 255);   // --focus-ring #9cc2ff
            secondaryText = inkCol;
        }
        else
        {
            panelBg = Color.FromArgb(255, 251, 244);     // --panel #fffbf4
            lineCol = Color.FromArgb(227, 213, 189);     // --line #e3d5bd
            inkCol = Color.FromArgb(44, 33, 24);         // --ink #2c2118
            mutedCol = Color.FromArgb(95, 80, 69);       // --muted #5f5045
            dimCol = Color.FromArgb(111, 96, 80);        // --dim #6f6050
            accentFrom = Color.FromArgb(238, 146, 105);  // --clay-primary #ee9269
            accentTo = Color.FromArgb(189, 88, 51);      //              -> #bd5833
            softBg = Color.FromArgb(247, 227, 215);      // --accent-soft #f7e3d7
            softLine = Color.FromArgb(217, 138, 99);     // --accent-line #d98a63
            focusRing = Color.FromArgb(180, 80, 42);     // --focus-ring #b4502a
            secondaryText = Color.FromArgb(143, 58, 28); // --accent-text #8f3a1c
        }
        string xaml = @"
<Window xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
        xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
        Title='CredLoop Shield' Width='472' Height='284'
        WindowStyle='None' AllowsTransparency='True' Background='Transparent'
        ShowInTaskbar='False' ShowActivated='True' Topmost='True' ResizeMode='NoResize'
        WindowStartupLocation='CenterScreen' FontFamily='Segoe UI'>
  <Border x:Name='Card' CornerRadius='14' BorderThickness='1' BorderBrush='@LINECOL' Background='@PANELBG' Margin='16'>
    <Border.Effect>
      <DropShadowEffect BlurRadius='22' ShadowDepth='0' Opacity='0.38' Color='#99000000'/>
    </Border.Effect>
    <Canvas x:Name='Pad' Width='438' Height='250' Background='Transparent'>
      <TextBlock Canvas.Left='28' Canvas.Top='20' Text='CREDLOOP SHIELD' FontSize='10.5' FontWeight='SemiBold' Foreground='@MUTED'/>
      <TextBlock x:Name='TitleText' Canvas.Left='28' Canvas.Top='46' Width='382' Text='' FontSize='16' FontWeight='Bold' Foreground='@INKCOL' TextWrapping='Wrap'/>
      <TextBlock x:Name='BodyText' Canvas.Left='28' Canvas.Top='96' Width='382' Text='' FontSize='12.3' Foreground='@MUTED' TextWrapping='Wrap'/>
      <Border x:Name='Pill' Canvas.Left='28' Canvas.Top='152' Width='382' Height='46' CornerRadius='10' BorderThickness='1' BorderBrush='@LINECOL' Background='@SOFTBG'>
        <Grid>
          <Grid.ColumnDefinitions>
            <ColumnDefinition Width='*'/>
            <ColumnDefinition Width='1'/>
            <ColumnDefinition Width='*'/>
          </Grid.ColumnDefinitions>
          <Border x:Name='SegConfirm' Grid.Column='0' CornerRadius='9' Background='@ACCENT' Cursor='Hand'>
            <TextBlock x:Name='SegConfirmText' Text='Confirm' FontSize='13' FontWeight='SemiBold' Foreground='White' HorizontalAlignment='Center' VerticalAlignment='Center'/>
          </Border>
          <Border Grid.Column='1' Width='1' Background='@PANELBG'/>
          <Border x:Name='SegNext' Grid.Column='2' CornerRadius='9' Background='Transparent' Cursor='Hand'>
            <TextBlock x:Name='SegNextText' Text='Next time' FontSize='13' Foreground='@INKCOL' HorizontalAlignment='Center' VerticalAlignment='Center'/>
          </Border>
        </Grid>
      </Border>
      <TextBlock Canvas.Left='28' Canvas.Top='212' Text='&#x2190; &#x2192; switch &#x00B7; Enter picks the highlighted one &#x00B7; Esc denies' FontSize='11' Foreground='@DIMCOL'/>
    </Canvas>
  </Border>
</Window>";
        return xaml
            .Replace("@PANELBG", Hex(panelBg))
            .Replace("@LINECOL", Hex(lineCol))
            .Replace("@INKCOL", Hex(inkCol))
            .Replace("@MUTED", Hex(mutedCol))
            .Replace("@DIMCOL", Hex(dimCol))
            .Replace("@ACCENT", Hex(accentFrom))
            .Replace("@SOFTBG", Hex(softBg));
    }


    // Reveal confirm (WPF dialog): the
    // tray is the human channel for the reveal gate. Proof rules unchanged: at least one
    // PHYSICAL input (keystroke OR click - both hooks only observe, nothing is swallowed)
    // while the card is open, and NO injected input of either kind - SendInput replays are
    // flagged by Windows, and UI-automation scripts produce NO real input events at all, so
    // neither can fake the owner. Interaction: Confirm / Next time buttons; left/right
    // switches focus, Enter activates the focused button, Esc denies. No visible countdown -
    // a silent 90 s auto-close matches the controller's own waiter.
    //
    // The window is WPF, parsed at runtime from BuildConfirmXaml - real gradients, rounded
    // corners, shadows and hover states as markup instead of the old hand-painted GDI+
    // math (the whole reason for the port). Everything security-relevant is untouched:
    // the observing hooks, the dialogSaw* proof flags, the result contract below. WPF
    // sizes are device-independent units, so the old manual DPI multiplication is gone.
    void ShowToast(string title, string body, string level)
    {
        // Auto-closing toast (owner 2026-11-28): Windows turns WinForms balloon tips into
        // PERSISTENT toasts that ignore their timeout and wait for a click — every
        // update-time honeypot balloon had to be dismissed by hand. This self-closing
        // panel closes itself after ~6 s (click closes it immediately).
        var f = new Form();
        f.FormBorderStyle = FormBorderStyle.None;
        f.StartPosition = FormStartPosition.Manual;
        f.TopMost = true;
        f.ShowInTaskbar = false;
        f.BackColor = Color.FromArgb(32, 42, 68);
        f.ForeColor = Color.White;
        f.Size = new Size(380, 92);
        var wa = Screen.PrimaryScreen.WorkingArea;
        f.Location = new Point(wa.Right - f.Width - 16, wa.Bottom - f.Height - 16);
        f.Opacity = 0;
        var mark = new Label();
        mark.Text = level == "error" ? "!" : (level == "warn" ? "!" : "\u2713");
        mark.Font = new Font("Segoe UI", 20f, FontStyle.Bold);
        mark.ForeColor = level == "info" ? Color.FromArgb(140, 220, 160) : Color.FromArgb(255, 200, 90);
        mark.Location = new Point(14, 22); mark.Size = new Size(34, 44);
        mark.TextAlign = ContentAlignment.MiddleCenter;
        var ttl = new Label();
        ttl.Text = title ?? "CredLoop Shield";
        ttl.Font = new Font("Segoe UI", 10f, FontStyle.Bold);
        ttl.Location = new Point(54, 12); ttl.Size = new Size(310, 22);
        var bdy = new Label();
        bdy.Text = body ?? "";
        bdy.Font = new Font("Segoe UI", 8.5f);
        bdy.ForeColor = Color.FromArgb(210, 218, 235);
        bdy.Location = new Point(54, 36); bdy.Size = new Size(310, 46);
        bdy.MaximumSize = new Size(310, 46);
        f.Controls.Add(mark); f.Controls.Add(ttl); f.Controls.Add(bdy);
        EventHandler close = (s, e) => f.Close();
        f.Click += close; mark.Click += close; ttl.Click += close; bdy.Click += close;
        var t = new System.Windows.Forms.Timer();
        t.Interval = 30;
        int tick = 0;
        t.Tick += (s, e) =>
        {
            tick++;
            if (tick <= 8) f.Opacity = (tick / 8.0) * 0.97;
            else if (tick > 210)
            {
                f.Opacity -= 0.12;
                if (f.Opacity <= 0.02) { t.Stop(); f.Close(); }
            }
        };
        f.FormClosed += (s, e) => { t.Stop(); t.Dispose(); };
        f.Show();
        t.Start();
    }

    void ShowConfirm(Dictionary<string, object> cmd)
    {
        // The confirm reqId is a STRING (the controller's waiter key) - read it as one; a
        // numeric read here once made the dialog grant unmatchable (found in the pwsh port).
        string reqId = Str(cmd, "reqId");
        string title = Str(cmd, "title") ?? "Confirm";
        string body = Str(cmd, "body") ?? "";
        string theme = Str(cmd, "theme");
        bool dark = theme == "dark" ? true : (theme == "light" ? false : systemAppsDark);

        dialogSawCleanKey = false;
        dialogSawInjectedKey = false;
        dialogSawCleanMouse = false;
        dialogSawInjectedMouse = false;
        dialogPhysKeyVk = 0; dialogPhysKeyAt = 0; dialogPhysClickAt = 0;
        // One nonce PER CARD. It leaves this process only in a verified confirm message,
        // so the service can bind its approval to a physically activated card.
        dialogProofNonce = Guid.NewGuid().ToString("N");
        string challenge = Str(cmd, "challenge");
        dialogArmed = true;
        // The inline owner card observes physical input through the hooks (nothing is
        // swallowed while the card is open). The SYSTEM card skips them entirely - UIPI is
        // its boundary (see the constructor) - so a hook that cannot install in the
        // cross-session host can never starve a real answer.
        if (!systemCardMode) { InstallPasteHook(); InstallMouseHook(); }
        bool allowed = false, expired = false;
        try
        {
            var w = (Wpf.Window)WpfMarkup.XamlReader.Parse(BuildConfirmXaml(dark));
            // P1 audit: the card's own HWND. An injected click counts against the proof
            // only while it lands on THIS window (see MouseHookProc).
            w.SourceInitialized += (sender, evtArgs) =>
            {
                dialogHwnd = new System.Windows.Interop.WindowInteropHelper(w).Handle;
                if (!systemCardMode) return;
                // The cross-session SYSTEM window does not grab foreground on its own, and an
                // unfocused WPF window receives no keyboard. Force foreground + topmost here and
                // re-assert after render (ContentRendered) when the window is actually ready.
                var hwnd = dialogHwnd;
                CardDiag("card hwnd=" + hwnd + " fg=" + GetForegroundWindow());
                ShowWindow(hwnd, 5);
                SetWindowPos(hwnd, new IntPtr(-1), 0, 0, 0, 0, 0x0001 | 0x0002 | 0x0010);
                SetForegroundWindow(hwnd);
                w.Activate();
            };
            w.ContentRendered += (sender, evtArgs) =>
            {
                if (!systemCardMode) return;
                var hwnd = dialogHwnd;
                int ticks = 0;
                var fgTimer = new WpfThread.DispatcherTimer { Interval = TimeSpan.FromMilliseconds(200) };
                fgTimer.Tick += (s2, e2) =>
                {
                    ticks++;
                    SetForegroundWindow(hwnd);
                    w.Activate();
                    if (ticks == 1 || ticks == 10) CardDiag("fg-assert tick=" + ticks + " fg=" + GetForegroundWindow() + " card=" + hwnd);
                    // Keep re-asserting while the card is UNANSWERED (audit 2026-11-23): the
                    // old loop gave up after 2 s, so a window that lost foreground early (or
                    // never got it) stayed deaf for the rest of its 90 s life - the owner
                    // pressed Confirm and nothing happened. Slower beat after the first two
                    // seconds: the same guarantee for the whole card, no busy polling.
                    if (ticks == 10) fgTimer.Interval = TimeSpan.FromSeconds(1);
                    if (!w.IsLoaded) fgTimer.Stop();
                };
                fgTimer.Start();
            };
            var segConfirm = (WpfControls.Border)w.FindName("SegConfirm");
            var segNext = (WpfControls.Border)w.FindName("SegNext");
            var segConfirmText = (WpfControls.TextBlock)w.FindName("SegConfirmText");
            var segNextText = (WpfControls.TextBlock)w.FindName("SegNextText");
            if (Str(cmd, "dismissLabel") == "Not now") segNextText.Text = "Not now";
            ((WpfControls.TextBlock)w.FindName("TitleText")).Text = title;
            ((WpfControls.TextBlock)w.FindName("BodyText")).Text = body;

            // The segmented interaction (owner plan 2026-11-15): the selection is THIS
            // card's own state - an index, never WPF focus. Root cause of the dead-arrow
            // report: the old card called btnPrimary.Focus() inside Loaded, which fired
            // before ShowDialog activated the window, so the first arrows landed nowhere.
            // With the selection held as app state, arrows slide the highlight through
            // the index from the first press; Enter runs the selected segment; Esc
            // denies; a click activates directly. Proof rules untouched: the hooks only
            // observe, a physical keystroke OR click satisfies the verified contract.
            var accentFill = segConfirm.Background;   // the baked accent brush (selected)
            var idleFill = segNext.Background;        // transparent (unselected)
            var inkFore = segConfirmText.Foreground;
            var muteFore = segNextText.Foreground;
            var selFore = new WpfMedia.SolidColorBrush(WpfMedia.Colors.White);
            selected = 0; // 0 = Confirm, 1 = Next time (shared static: WPF + SYSTEM raw input)
            Action render = () =>
            {
                segConfirm.Background = selected == 0 ? accentFill : idleFill;
                segNext.Background = selected == 1 ? accentFill : idleFill;
                segConfirmText.Foreground = selected == 0 ? selFore : muteFore;
                segNextText.Foreground = selected == 1 ? selFore : muteFore;
            };
            cardRender = render;
            render();

            // Keyboard: the tunnel handler runs BEFORE anything else sees the key.
            // Arrows slide the selection through app state; Enter runs it; Esc denies.
            w.PreviewKeyDown += (sender, e) =>
            {
                if (systemCardMode) CardDiag("wpfKey " + e.Key + " fg=" + GetForegroundWindow());
                // A posted message never reaches the hooks, so it has no physical witness.
                // Ignore it instead of letting it drive the selection or the result.
                if (e.Key == WpfInput.Key.Left || e.Key == WpfInput.Key.Right)
                {
                    if (!DialogPhysAnswer(e.Key == WpfInput.Key.Left ? 0x25 : 0x27)) { e.Handled = true; return; }
                    selected = 1 - selected;
                    render();
                    e.Handled = true;
                }
                else if (e.Key == WpfInput.Key.Enter)
                {
                    if (!DialogPhysAnswer(0x0D)) { e.Handled = true; return; }
                    w.DialogResult = selected == 0; // setting it closes the dialog
                    e.Handled = true;
                }
                else if (e.Key == WpfInput.Key.Escape)
                {
                    if (!DialogPhysAnswer(0x1B)) { e.Handled = true; return; }
                    w.DialogResult = false;
                    e.Handled = true;
                }
            };
            segConfirm.MouseLeftButtonDown += (sender, e) => { if (DialogPhysClick()) w.DialogResult = true; };
            segNext.MouseLeftButtonDown += (sender, e) => { if (DialogPhysClick()) w.DialogResult = false; };
            var timeout = new WpfThread.DispatcherTimer { Interval = TimeSpan.FromSeconds(90) }; // silent; matches the controller's waiter
            timeout.Tick += (sender, e) => { expired = true; timeout.Stop(); w.Close(); };
            timeout.Start();
            allowed = w.ShowDialog() == true;
            timeout.Stop();
        }
        catch (Exception ex)
        {
            // Never silent (audit 2026-11-23): a swallowed exception made a broken card look
            // exactly like the owner pressing "Next time" - a denial that never happened.
            allowed = false;
            CardDiag("card-EX " + ex.GetType().Name + ": " + ex.Message + " @ " + ex.StackTrace);
        }
        dialogArmed = false;
        dialogHwnd = IntPtr.Zero;
        // B: the hooks stay installed for the helper's lifetime (pure observers) - closing
        // the card must not strip the copy-proof stamp the rewind depends on.
        // The SYSTEM card's human boundary is the OS integrity level: UIPI blocks any
        // same-user agent from reaching its window, so a reached and answered card is proof
        // of a human at the interactive session. The inline owner card still needs the hook
        // witness, since a same-user process can post to it.
        bool verified = systemCardMode
            ? true
            : (dialogSawCleanKey || dialogSawCleanMouse) && !dialogSawInjectedKey && !dialogSawInjectedMouse;
        bool approved = allowed && verified;
        if (systemCardMode) CardDiag("verdict allowed=" + allowed + " verified=" + verified + " approved=" + approved);
        var reply = new Dictionary<string, object> { { "t", "confirm" }, { "reqId", reqId }, { "allowed", approved }, { "expired", expired } };
        // The nonce exists only on a physically verified approval, and only for this card.
        // A service challenge is echoed when supplied; the self-generated nonce is the
        // fallback for cards the controller did not pre-bind.
        reply["proof"] = approved ? (challenge ?? dialogProofNonce) : null;
        Send(reply);
    }

    // ---- Minimal JSON (Security architecture 2.0, 2026-11-13) ---------------------------------
    // Dependency-free JSON for the helper protocol, compiled identically by the 5.1 floor
    // (System.Web.Extensions / JavaScriptSerializer does NOT exist on pwsh 7's .NET) and by
    // pwsh 7+ (.NET 10). Covers exactly the protocol surface: flat objects of strings,
    // numbers, booleans, nulls + one nested array of flat objects. Escapes are complete.
    static object MiniParse(string s)
    {
        var p = new MiniParser(s);
        return p.ParseValue();
    }

    static string MiniSerialize(object o)
    {
        if (o == null) return "null";
        if (o is bool) return (bool)o ? "true" : "false";
        if (o is string) return MiniStr((string)o);
        if (o is long || o is int || o is short || o is byte) return Convert.ToString(o, System.Globalization.CultureInfo.InvariantCulture);
        if (o is double) return Convert.ToString(o, System.Globalization.CultureInfo.InvariantCulture);
        var d = o as Dictionary<string, object>;
        if (d != null)
        {
            var b = new StringBuilder("{");
            bool first = true;
            foreach (var kv in d)
            {
                if (!first) b.Append(',');
                first = false;
                b.Append(MiniStr(kv.Key)).Append(':').Append(MiniSerialize(kv.Value));
            }
            return b.ToString() + "}";
        }
        if (o is System.Collections.IEnumerable)
        {
            var b = new StringBuilder("[");
            bool first = true;
            foreach (var v in (System.Collections.IEnumerable)o)
            {
                if (!first) b.Append(',');
                first = false;
                b.Append(MiniSerialize(v));
            }
            return b.ToString() + "]";
        }
        return MiniStr(o.ToString());
    }

    sealed class MiniParser
    {
        readonly string s; int i;
        public MiniParser(string s) { this.s = s; }
        public object ParseValue()
        {
            SkipWs();
            if (i >= s.Length) return null;
            char c = s[i];
            if (c == '{') return ParseObj();
            if (c == '[') return ParseArr();
            if (c == '"') return ParseStr();
            if (c == 't') { i += 4; return (object)true; }
            if (c == 'f') { i += 5; return (object)false; }
            if (c == 'n') { i += 4; return null; }
            return ParseNum();
        }
        void SkipWs() { while (i < s.Length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++; }
        Dictionary<string, object> ParseObj()
        {
            var d = new Dictionary<string, object>();
            i++; SkipWs();
            if (i < s.Length && s[i] == '}') { i++; return d; }
            while (i < s.Length)
            {
                SkipWs();
                string k = ParseStr();
                SkipWs(); i++; // ':'
                d[k] = ParseValue();
                SkipWs();
                if (i < s.Length && s[i] == ',') { i++; continue; }
                if (i < s.Length && s[i] == '}') { i++; return d; }
                return d; // malformed: stop safely with what was parsed
            }
            return d;
        }
        List<object> ParseArr()
        {
            var a = new List<object>();
            i++; SkipWs();
            if (i < s.Length && s[i] == ']') { i++; return a; }
            while (i < s.Length)
            {
                a.Add(ParseValue());
                SkipWs();
                if (i < s.Length && s[i] == ',') { i++; continue; }
                if (i < s.Length && s[i] == ']') { i++; return a; }
                return a;
            }
            return a;
        }
        string ParseStr()
        {
            var b = new StringBuilder();
            i++; // opening quote
            while (i < s.Length)
            {
                char c = s[i++];
                if (c == '"') break;
                if (c == '\\')
                {
                    char e = s[i++];
                    switch (e)
                    {
                        case '"': b.Append('"'); break;
                        case '\\': b.Append('\\'); break;
                        case '/': b.Append('/'); break;
                        case 'b': b.Append('\b'); break;
                        case 'f': b.Append('\f'); break;
                        case 'n': b.Append('\n'); break;
                        case 'r': b.Append('\r'); break;
                        case 't': b.Append('\t'); break;
                        case 'u': b.Append((char)Convert.ToInt32(s.Substring(i, 4), 16)); i += 4; break;
                        default: b.Append(e); break;
                    }
                } else b.Append(c);
            }
            return b.ToString();
        }
        object ParseNum()
        {
            int start = i;
            while (i < s.Length && "-+.0123456789eE".IndexOf(s[i]) >= 0) i++;
            string n = s.Substring(start, i - start);
            long l; if (long.TryParse(n, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out l)) return (object)l;
            return (object)double.Parse(n, System.Globalization.CultureInfo.InvariantCulture);
        }
    }

    static string MiniStr(string s)
    {
        var b = new StringBuilder("\"");
        foreach (char c in s)
        {
            switch (c)
            {
                case '"': b.Append("\\\""); break;
                case '\\': b.Append("\\\\"); break;
                case '\b': b.Append("\\b"); break;
                case '\f': b.Append("\\f"); break;
                case '\n': b.Append("\\n"); break;
                case '\r': b.Append("\\r"); break;
                case '\t': b.Append("\\t"); break;
                default:
                    if (c < ' ') b.Append("\\u" + ((int)c).ToString("x4"));
                    else b.Append(c);
                    break;
            }
        }
        return b.ToString() + "\"";
    }

    // The only egress of the SYSTEM card. It sends the one-time secret and the verdict,
    // never a key. The pipe DACL (SYSTEM only) is what makes this a human gate: a
    // same-user process holding the readable Shield token cannot open the pipe.
    static void SystemAttest(bool approved, string proof, bool expired)
    {
        // Audit 2026-11-23: a DENY used to return here, so nothing ever reached the attest
        // pipe. The service then waited out the whole card TTL and the broker answered
        // 502 "confirm-pipe-timeout" after 95 s instead of a fast 403 - a denial and a
        // hang were indistinguishable on the wire. The pipe auth is the same one-time
        // secret either way; only `granted` differs.
        if (proof != systemSecret) return;
        try
        {
            IntPtr h = CreateFileW(systemPipe, 0x40000000, 0, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (h == new IntPtr(-1) || h == IntPtr.Zero) return;
            var hello = "{\"hello\":{\"token\":\"" + systemSecret + "\"}}\n";
            var verdict = "{\"credId\":\"" + systemCredId + "\",\"secret\":\"" + systemSecret +
                          "\",\"granted\":" + (approved ? "true" : "false") +
                          ",\"expired\":" + (expired ? "true" : "false") + "}\n";
            var bytes = Encoding.UTF8.GetBytes(hello + verdict);
            uint written;
            WriteFile(h, bytes, (uint)bytes.Length, out written, IntPtr.Zero);
            CloseHandle(h);
        }
        catch (Exception) { }
    }

    void Send(Dictionary<string, object> m)
    {
        if (systemCardMode)
        {
            // A DENY carries no proof by design (proof exists only for an approval), so the
        // one-time secret stands in for it: the deny is attributable and REPORTED (audit
        // 2026-11-23). A silent deny left the service waiting its full card TTL.
        if (Str(m, "t") == "confirm") SystemAttest(Bool(m, "allowed"), Str(m, "proof") ?? systemSecret, Bool(m, "expired"));
            return;
        }
        // Explicit Monitor calls, NOT the `lock` keyword: pwsh on .NET 10 cannot compile
        // `lock` under an explicit -ReferencedAssemblies list (CS0656 - the compiler-required
        // Monitor members never bind there, verified 2026-11-16), while a plain method call
        // resolves normally. Identical semantics on the 5.1 floor.
        Monitor.Enter(outLock);
        try { stdout.WriteLine(MiniSerialize(m)); }
        finally { Monitor.Exit(outLock); }
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == WM_CLIPBOARDUPDATE) OnClipboardChanged();
        base.WndProc(ref m);
    }

    void OnClipboardChanged()
    {
        uint seq = GetClipboardSequenceNumber();
        if (seq <= ownSeq || seq == lastSeq) return; // our own write, or a repeat notification
        lastSeq = seq;
        string text = null;
        bool unreadable = false;
        for (int attempt = 0; attempt < 6; attempt++)
        {
            try
            {
                if (Clipboard.ContainsText(TextDataFormat.UnicodeText)) text = Clipboard.GetText(TextDataFormat.UnicodeText);
                unreadable = false;
                break;
            }
            catch (Exception) { unreadable = true; Thread.Sleep(15); } // another app is holding the clipboard
        }
        if (unreadable) { Send(new Dictionary<string, object> { { "t", "clipfail" } }); return; }
        if (string.IsNullOrEmpty(text)) return; // not text (image, files, ...): nothing to protect here
        if (text.Length > maxChars)
        {
            Send(new Dictionary<string, object> { { "t", "clip" }, { "seq", seq }, { "text", "" }, { "big", text.Length } });
            return;
        }
        // pc = ms since the last physical Ctrl+C (negative when there is no fresh stamp):
        // the Shield honors a rewind/grace re-copy only when this is within its window.
        Send(new Dictionary<string, object> { { "t", "clip" }, { "seq", seq }, { "text", text }, { "pc", unchecked(Environment.TickCount - lastPhysCopyTick) } });
    }

    void ReadCommands()
    {
        using (var r = new StreamReader(Console.OpenStandardInput(), new UTF8Encoding(false)))
        {
            string line;
            while ((line = r.ReadLine()) != null)
            {
                if (line.Length == 0) continue;
                Dictionary<string, object> cmd;
                try { cmd = MiniParse(line) as Dictionary<string, object>; }
                catch (Exception) { continue; }
                if (cmd == null) continue;
                try { BeginInvoke((MethodInvoker)(() => Handle_(cmd))); } catch (Exception) { }
            }
        }
        // Controller went away (crashed or killed): say so loudly, then leave.
        try { BeginInvoke((MethodInvoker)ControllerLost); } catch (Exception) { Environment.Exit(1); }
    }

    void ControllerLost()
    {
        if (quitting) return;
        tray.Icon = iconDown;
        tray.Text = "CredLoop Shield: STOPPED, not protecting";
        tray.ShowBalloonTip(10000, "CredLoop Shield stopped", "Your clipboard is NOT being protected. Start the Shield again.", ToolTipIcon.Error);
        var t = new System.Windows.Forms.Timer { Interval = 10000 };
        t.Tick += (s, e) => Shutdown();
        t.Start();
    }

    void Shutdown()
    {
        quitting = true;
        RemovePasteHook();
        RemoveMouseHook();
        try { RemoveClipboardFormatListener(Handle); } catch (Exception) { }
        tray.Visible = false;
        tray.Dispose();
        Application.Exit();
    }

    static string Str(Dictionary<string, object> d, string k) { object v; return d.TryGetValue(k, out v) && v != null ? v.ToString() : null; }
    static long Num(Dictionary<string, object> d, string k, long def) { object v; if (d.TryGetValue(k, out v) && v != null) { try { return Convert.ToInt64(v); } catch (Exception) { } } return def; }
    static bool Bool(Dictionary<string, object> d, string k) { object v; return d.TryGetValue(k, out v) && v is bool && (bool)v; }

    void Handle_(Dictionary<string, object> cmd)
    {
        switch (Str(cmd, "c"))
        {
            case "set": SetText(cmd); break;
            case "clear": ClearIfOurs(cmd); break;
            case "state":
                mode = Str(cmd, "mode") ?? "on";
                tray.Icon = mode == "on" ? iconOn : iconDown;
                // Windows NotifyIcon.Text hard-cap is 63 chars and the SETTER itself throws
                // on longer values - clamp BEFORE assigning, never after (2026-11-07 crash).
                var tipText = Str(cmd, "tip"); if (string.IsNullOrEmpty(tipText)) tipText = "CredLoop Shield";
                if (tipText.Length > 63) tipText = tipText.Substring(0, 63);
                tray.Text = tipText;
                break;
            case "menu": ApplyMenu(cmd); break;
            case "toast":
                ShowToast(Str(cmd, "title") ?? "CredLoop Shield", Str(cmd, "body") ?? "", Str(cmd, "level"));
                break;
            case "quit": quitting = true; RemovePasteHook(); Shutdown(); break;
            case "pasteLock": SetPasteLock(Str(cmd, "mode") ?? "off", Num(cmd, "reqId", 0)); break;
            case "openUrl":
                // "Open dashboard": hand the URL to the shell. The Shield only ever sends the
                // dashboard's own loopback origin, so this cannot be turned into an open-proxy.
                try { System.Diagnostics.Process.Start(Str(cmd, "url") ?? "http://127.0.0.1:8787"); }
                catch (Exception) { tray.ShowBalloonTip(4000, "CredLoop Shield", "Could not open the dashboard. Start it from the Start menu, or browse to http://127.0.0.1:8787.", ToolTipIcon.Warning); }
                break;
            case "confirm": ShowConfirm(cmd); break;
        }
    }

    void SetText(Dictionary<string, object> cmd)
    {
        long reqId = Num(cmd, "reqId", 0);
        long ifSeq = Num(cmd, "ifSeq", -1);
        var reply = new Dictionary<string, object> { { "t", "set" }, { "reqId", reqId } };
        if (ifSeq >= 0 && GetClipboardSequenceNumber() != (uint)ifSeq)
        {
            reply["ok"] = false; reply["reason"] = "stale"; Send(reply); return; // the user copied something newer
        }
        string text = Str(cmd, "text") ?? "";
        bool exclude = Bool(cmd, "exclude");
        string error = null;
        for (int attempt = 0; attempt < 10; attempt++)
        {
            try
            {
                var data = new DataObject();
                data.SetText(text, TextDataFormat.UnicodeText);
                if (exclude)
                {
                    // Keep raw values out of Win+V history, cloud sync, and clipboard-monitoring tools that honour these flags.
                    data.SetData("ExcludeClipboardContentFromMonitorProcessing", new MemoryStream(new byte[] { 1, 0, 0, 0 }));
                    data.SetData("CanIncludeInClipboardHistory", new MemoryStream(new byte[] { 0, 0, 0, 0 }));
                    data.SetData("CanUploadToCloudClipboard", new MemoryStream(new byte[] { 0, 0, 0, 0 }));
                }
                Clipboard.SetDataObject(data, true, 5, 20);
                error = null;
                break;
            }
            catch (Exception e) { error = e.GetType().Name; Thread.Sleep(20); }
        }
        if (error != null) { reply["ok"] = false; reply["reason"] = error; Send(reply); return; }
        ownSeq = GetClipboardSequenceNumber();
        reply["ok"] = true; reply["seq"] = ownSeq;
        Send(reply);
    }

    void ClearIfOurs(Dictionary<string, object> cmd)
    {
        long only = Num(cmd, "onlyIfSeq", -1);
        var reply = new Dictionary<string, object> { { "t", "clear" }, { "reqId", Num(cmd, "reqId", 0) } };
        // P2 audit: a clear without a REAL seq never runs - the old "-1 meant
        // unconditional" made a stale menu click wipe the user's CURRENT clipboard.
        if (only < 0) { reply["ok"] = false; reply["reason"] = "needs-onlyIfSeq"; Send(reply); return; }
        if (GetClipboardSequenceNumber() != (uint)only) { reply["ok"] = false; reply["reason"] = "stale"; Send(reply); return; } // the user copied something else since
        try
        {
            Clipboard.Clear();
            ownSeq = GetClipboardSequenceNumber();
            reply["ok"] = true;
            reply["seq"] = ownSeq;
        }
        catch (Exception e) { reply["ok"] = false; reply["reason"] = e.GetType().Name; }
        Send(reply);
    }

    // one signature for the key->endpoint rows: a vendor change alone must repaint too.
    static string VendorSig(Dictionary<string, object> cmd)
    {
        var list = cmd.ContainsKey("vendors") ? cmd["vendors"] as System.Collections.IEnumerable : null;
        if (list == null) return "";
        var sb = new System.Text.StringBuilder();
        foreach (var o in list) { var d = o as Dictionary<string, object>; if (d != null) sb.Append(Str(d, "label")).Append('~'); }
        return sb.ToString();
    }

    void ApplyMenu(Dictionary<string, object> cmd)
    {
        // Rebuild ONLY when a menu-visible field changed. A republish every command poll
        // (and every clipboard event) used to recreate all items and fight the cursor.
        string key = string.Join("|", new[] {
            Bool(cmd, "undo").ToString(), Bool(cmd, "pasteLock").ToString(), Bool(cmd, "off").ToString(),
            Bool(cmd, "armed").ToString(), Str(cmd, "revealMode"), Bool(cmd, "updateStaged").ToString(),
            Bool(cmd, "updateKnown").ToString(), Str(cmd, "updateVersion"),
            Bool(cmd, "paused").ToString(), VendorSig(cmd)
        });
        if (key == menuStateKey) return;
        menuStateKey = key;
        BuildMenu(cmd);
    }

    string menuStateKey = null;

    void BuildMenu(Dictionary<string, object> st)
    {
        bool canUndo = Bool(st, "undo"), pasteLocked = Bool(st, "pasteLock"), off = Bool(st, "off"), armed = Bool(st, "armed");
        bool paused = Bool(st, "paused");
        bool updateStaged = Bool(st, "updateStaged"), updateKnown = Bool(st, "updateKnown");
        string revealMode = Str(st, "revealMode");
        menu.Items.Clear();
        // The head line states the live state, including the ARMED switch (owner ask
        // 2026-11-16: the disarmed state must be visible in the menu, not only in the
        // hover tooltip). Precedence mirrors the tooltip: mode-off loudest, then the
        // paste-block countdown, then disarmed, then protecting. While a raw value is
        // exposed it also names the countdown (the seconds come from the Shield's state
        // frame, so the TRAY TOOLTIP is the line that ticks once per second - this head
        // line is not repainted per second, a menu that repaints under the cursor fights
        // the click).
        var headText = off ? "CredLoop Shield: PROTECTION OFF (turn it on in the dashboard)"
            : (paused ? "CredLoop Shield: PAUSED - copies left untouched"
            : (pasteLocked ? "CredLoop Shield: protecting - paste-blocked"
            : "CredLoop Shield: protecting"));
        var head = new ToolStripMenuItem(headText) { Enabled = false };
        menu.Items.Add(head);
        menu.Items.Add(new ToolStripSeparator());
        // Owner cleanup menu (owner plan 2026-11-15): one switch, one undo, one rescue, one
        // door to the dashboard. Removed: the arm switch, the vendor list, bypass, the timed
        // pauses. The reveal-protection mode came BACK to the tray (
        // "bring it to the shield tray") - see the submenu below.
        var undo = new ToolStripMenuItem("Undo last cloak (restores the original, deletes the fake key entry)") { Enabled = canUndo };
        undo.Click += (s, e) => Emit("undo", null);
        menu.Items.Add(undo);
        // Keys overview (owner ask 2026-11-30: the compact "cloak key -> endpoint" table that
        // the 2026-11-15 cleanup deleted and never rebuilt). Read-only rows: the short
        // reference and the host it is bound to, or the one-line recovery when it is not
        // paired. Nothing here is clickable - it answers "what is in my vault?" in one look.
        var vendors = new List<Dictionary<string, object>>();
        var vendorList = st.ContainsKey("vendors") ? st["vendors"] as System.Collections.IEnumerable : null;
        if (vendorList != null)
            foreach (var o in vendorList) { var d = o as Dictionary<string, object>; if (d != null) vendors.Add(d); }
        var vm = new ToolStripMenuItem(vendors.Count > 0 ? "Cloak keys -> endpoint" : "Cloak keys -> endpoint (none yet)") { Enabled = vendors.Count > 0 };
        foreach (var v in vendors)
            vm.DropDownItems.Add(new ToolStripMenuItem(Str(v, "label") ?? "") { Enabled = false });
        menu.Items.Add(vm);
        if (pasteLocked)
        {
            var clear = new ToolStripMenuItem("Clear clipboard now");
            clear.Click += (s, e) => Emit("clearNow", null);
            menu.Items.Add(clear);
            menu.Items.Add(new ToolStripSeparator());
        }
        // The tray switch pauses the clipboard Shield. The
        // dashboard toggle is the master: when it is OFF this item is greyed and says where
        // to turn it back on; when it is ON the tray pauses/resumes the clipboard work only.
        var prot = new ToolStripMenuItem(off ? "Protection is OFF (turn it on in the dashboard)"
            : (paused ? "Resume protection" : "Pause protection (copies left untouched)"));
        prot.Enabled = !off;
        prot.Click += (s, e) => Emit("togglePause", null);
        menu.Items.Add(prot);
        // Reveal protection + decoy rotation, back in the tray.
        // The menu click IS the human act, so both run straight away on the shield token -
        // the service already accepts that scope for these two routes (no dashboard hop, no
        // card asking the owner to confirm himself). The checkmarks show the live mode.
        var rev = new ToolStripMenuItem("Reveal protection");
        var revDecoy = new ToolStripMenuItem("Honeypot tokens (fake tokens catch thieves)") { Checked = revealMode != "tray" };
        revDecoy.Click += (s, e) => Emit("revealMode", "decoy");
        var revTray = new ToolStripMenuItem("Ask in the tray (once per session)") { Checked = revealMode == "tray" };
        revTray.Click += (s, e) => Emit("revealMode", "tray");
        var rot = new ToolStripMenuItem("Rotate honeypot tokens");
        rot.Click += (s, e) => Emit("rotateDecoys", null);
        rev.DropDownItems.Add(revDecoy);
        rev.DropDownItems.Add(revTray);
        rev.DropDownItems.Add(new ToolStripSeparator());
        rev.DropDownItems.Add(rot);
        rev.DropDown.Renderer = darkRenderer; // a drop-down does NOT inherit the owner's renderer
        menu.Items.Add(rev);
        var dash = new ToolStripMenuItem("Open dashboard");
        dash.Click += (s, e) => Emit("openDashboard", null);
        menu.Items.Add(dash);
        // Owner 2026-12-12: the tray update line is the one-click install again (one UAC).
        // A staged build enables it and the click is the human act; up to date stays a
        // disabled status line with the version inline. Build the punctuation from code
        // points so this no-BOM .ps1 reads the same glyphs under Windows PowerShell 5.1.
        // The Shield queues the staged update.
        var updVer = "v" + (string.IsNullOrEmpty(Str(st, "updateVersion")) ? "\u2014" : Str(st, "updateVersion"));
        var sep = "\u00B7";
        var arrow = "\u2192";
        var updText = updateStaged ? ("CredLoop update " + sep + " " + updVer + " " + arrow + " install now")
                                   : ("CredLoop update - up to date " + sep + " " + updVer);
        var upd = new ToolStripMenuItem(updText) { Enabled = updateStaged };
        upd.Click += (s, e) => Emit("update", null);
        menu.Items.Add(upd);
        menu.Items.Add(new ToolStripSeparator());
        var quit = new ToolStripMenuItem("Quit CredLoop Shield");
        quit.Click += (s, e) => Emit("quit", null);
        menu.Items.Add(quit);
    }
    void Emit(string item, string arg)
    {
        var m = new Dictionary<string, object> { { "t", "menu" }, { "item", item } };
        if (arg != null) m["arg"] = arg;
        Send(m);
    }

    public static void Run(int maxChars)
    {
        Application.EnableVisualStyles();
        Application.Run(new CloakShieldHost(maxChars));
    }

    // One-shot SYSTEM card. The challenge slot carries the one-time secret so the
    // existing hook-verified ShowConfirm path produces the proof; SystemAttest turns
    // an approved, verified answer into a pipe message. No key is in this process.
    public static void RunSystemCard(string secret, string credId, string pipe, string theme, int maxChars)
    {
        systemCardMode = true;
        systemSecret = secret;
        systemCredId = credId;
        systemPipe = pipe;
        Application.EnableVisualStyles();
        var host = new CloakShieldHost(maxChars, true);
        var cmd = new Dictionary<string, object> {
            { "reqId", "system" },
            { "title", "Confirm key reveal" },
            { "body", "SYSTEM card | App unverified | ID " + credId.Substring(credId.Length - 6) + "\nShow for 15 seconds. Never copied." },
            { "challenge", secret },
            { "theme", theme }
        };
        host.ShowConfirm(cmd);
        Application.Exit();
    }
}
'@
if ($PSVersionTable.PSVersion.Major -ge 7) {
  # pwsh 7, two-step: first the no-refs compile (Add-Type references the loaded assemblies
  # on .NET 8/9 - the WinForms + WPF loads at the top are enough). pwsh on .NET 10 dropped
  # that behavior, so fall back to an explicit list - core assemblies by simple name, the
  # WPF stack and the WinForms facade chain resolve ONLY by file path there (probed
  # 2026-11-16; and `lock` cannot compile under an explicit list on .NET 10 - CS0656 -
  # which is why Send() uses explicit Monitor calls instead of the keyword).
  try {
    Add-Type -TypeDefinition $cs -ErrorAction Stop
  } catch {
    $rtDir = Split-Path ([object].Assembly.Location)
    Add-Type -ReferencedAssemblies @('System.Private.CoreLib','System.Runtime','System.Collections','System.Linq','netstandard','System.Console','System.Text.Encoding.Extensions','System.Threading.Thread','System.ComponentModel.Primitives','System.ComponentModel.TypeConverter','System.Drawing.Primitives','System.Drawing.Common','System.Windows.Forms','System.Windows.Forms.Primitives','System.Drawing','System.Threading','System.Diagnostics.Process',"$rtDir\PresentationFramework.dll","$rtDir\PresentationCore.dll","$rtDir\WindowsBase.dll","$rtDir\System.Xaml.dll","$rtDir\System.Private.Windows.GdiPlus.dll","$rtDir\System.Private.Windows.Core.dll") -TypeDefinition $cs
  }
} else {
  # 5.1 floor: the classic reference list + WPF (the card parses XAML at runtime; the C#
  # has no serializer dependency at all).
  Add-Type -ReferencedAssemblies System.Windows.Forms, System.Drawing, PresentationFramework, PresentationCore, WindowsBase, System.Xaml -TypeDefinition $cs
}

# The confirm card wears the dashboard theme when the page supplies one; with none it
# follows the OS app theme. Read HERE, in PowerShell, so both runtimes share one path
# (no registry API dependency inside the C#).
$appsDark = $false
try {
  $v = (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name AppsUseLightTheme -ErrorAction Stop).AppsUseLightTheme
  $appsDark = ($v -eq 0)
} catch { $appsDark = $false }
[CloakShieldHost]::SetSystemTheme($appsDark)

if ($SystemCard) {
  [CloakShieldHost]::RunSystemCard($CardSecret, $CardCredId, $AttestPipe, $CardTheme, $MaxChars)
  exit 0
}
[CloakShieldHost]::Run($MaxChars)

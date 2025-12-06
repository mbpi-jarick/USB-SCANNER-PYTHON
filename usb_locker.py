"""
USB Sentinel - A Comprehensive USB Security Tool
Version: 2.0.2
Features:
- Enable/Disable/Read-Only modes for USB storage.
- Device Whitelisting to allow only specific devices.
- Timed access for temporary usage.
- Live system tray icon status.
- Detailed event logging with an in-app viewer.
- Professional UI based on a custom stylesheet.
"""
import sys
import winreg
import json
import hashlib
import logging
import subprocess
import threading
import wmi
from ctypes import wintypes
import ctypes
from PyQt6.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QPushButton, QLabel, QMessageBox,
    QSystemTrayIcon, QMenu, QDialog, QLineEdit, QDialogButtonBox, QGroupBox,
    QRadioButton, QHBoxLayout, QFrame, QFormLayout, QTabWidget, QTextEdit,
    QListWidget, QListWidgetItem, QStyle, QProgressDialog
)
from PyQt6.QtGui import QAction, QFont, QIcon
from PyQt6.QtCore import Qt, QTimer, QThread, pyqtSignal, QObject

# --- Constants & Configuration ---
APP_NAME = "USB Sentinel - Masterbatch Philippines Inc."
CONFIG_FILE = "usb_sentinel_config.json"
LOG_FILE = "usb_sentinel.log"

# Registry Keys
USBSTOR_KEY = r"SYSTEM\CurrentControlSet\Services\USBSTOR"
WRITE_PROTECT_KEY = r"SYSTEM\CurrentControlSet\Control\StorageDevicePolicies"

# USB States
STATE_ENABLED = "ENABLED"
STATE_DISABLED = "DISABLED"
STATE_READ_ONLY = "READ_ONLY"
STATE_WHITELIST_ACTIVE = "WHITELIST_ACTIVE"

# --- UI STYLESHEET ---
MATERIAL_STYLESHEET = """
QWidget {
    font-family: Segoe UI;
    font-size: 10pt;
    background-color: #303030;
    color: #FFFFFF;
}
QTabWidget::pane {
    border-top: 2px solid #555555;
}
QTabBar::tab {
    background: #404040;
    border: 1px solid #505050;
    padding: 10px 20px;
    border-top-left-radius: 4px;
    border-top-right-radius: 4px;
}
QTabBar::tab:selected {
    background: #3F51B5; /* Indigo */
    color: #FFFFFF;
    border-bottom-color: #3F51B5;
}
QTabBar::tab:!selected {
    margin-top: 2px;
}
QGroupBox {
    background-color: #383838;
    border: 1px solid #505050;
    border-radius: 5px;
    margin-top: 1ex;
    font-weight: bold;
}
QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top center;
    padding: 0 5px;
}
QPushButton {
    background-color: #3F51B5; /* Indigo */
    color: #FFFFFF;
    border: none;
    padding: 8px 16px;
    border-radius: 4px;
    font-weight: bold;
}
QPushButton:hover {
    background-color: #4459C3;
}
QPushButton:pressed {
    background-color: #394EAE;
}
QPushButton:disabled {
    background-color: #5A5A5A;
    color: #909090;
}
QLabel {
    background: transparent;
}
QLineEdit, QTextEdit, QListWidget {
    background-color: #252525;
    border: 1px solid #505050;
    border-radius: 4px;
    padding: 5px;
}
QRadioButton::indicator {
    width: 16px;
    height: 16px;
}
QMessageBox {
    background-color: #383838;
}
"""


# --- Custom Logging Handler for GUI ---
class QtLogHandler(logging.Handler, QObject):
    log_updated = pyqtSignal(str)

    def __init__(self):
        logging.Handler.__init__(self)
        QObject.__init__(self)

    def emit(self, record):
        msg = self.format(record)
        self.log_updated.emit(msg)


# --- Core System Interaction Logic ---
class USBManager:
    """Handles all low-level system interactions (Registry, WMI, PnPUtil)."""

    def __init__(self, logger):
        self.logger = logger
        self.wmi_service = wmi.WMI()

    def _set_registry_value(self, hkey, key_path, value_name, value):
        try:
            key = winreg.CreateKey(hkey, key_path)
            winreg.SetValueEx(key, value_name, 0, winreg.REG_DWORD, value)
            winreg.CloseKey(key)
            return True
        except Exception as e:
            self.logger.error(f"Failed to set registry key {key_path}\\{value_name}: {e}")
            return False

    def get_status(self):
        config = load_config()
        if config.get("startup_state") == STATE_WHITELIST_ACTIVE:
            return STATE_WHITELIST_ACTIVE

        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, USBSTOR_KEY)
            start_val, _ = winreg.QueryValueEx(key, "Start")
            winreg.CloseKey(key)
            if start_val == 4:
                return STATE_DISABLED
        except FileNotFoundError:
            return STATE_DISABLED

        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, WRITE_PROTECT_KEY)
            write_protect_val, _ = winreg.QueryValueEx(key, "WriteProtect")
            winreg.CloseKey(key)
            if write_protect_val == 1:
                return STATE_READ_ONLY
        except FileNotFoundError:
            pass

        return STATE_ENABLED

    def set_state(self, state):
        self.logger.info(f"Setting system-wide USB policy to: {state}")
        if state == STATE_ENABLED:
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, USBSTOR_KEY, "Start", 3)
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, WRITE_PROTECT_KEY, "WriteProtect", 0)
        elif state == STATE_DISABLED:
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, USBSTOR_KEY, "Start", 4)
        elif state == STATE_READ_ONLY:
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, USBSTOR_KEY, "Start", 3)
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, WRITE_PROTECT_KEY, "WriteProtect", 1)
        elif state == STATE_WHITELIST_ACTIVE:
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, USBSTOR_KEY, "Start", 3)
            self._set_registry_value(winreg.HKEY_LOCAL_MACHINE, WRITE_PROTECT_KEY, "WriteProtect", 0)

        config = load_config()
        config['startup_state'] = state
        save_config(config)

    def get_connected_usb_storage_devices(self):
        devices = []
        try:
            for disk in self.wmi_service.Win32_DiskDrive(InterfaceType="USB"):
                devices.append({
                    "caption": disk.Caption,
                    "pnp_device_id": disk.PNPDeviceID
                })
        except Exception as e:
            self.logger.error(f"Could not query WMI for USB devices: {e}")
        return devices

    def _run_pnputil(self, args):
        try:
            command = ["pnputil.exe"] + args
            self.logger.info(f"Executing command: {' '.join(command)}")
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            result = subprocess.run(
                command, capture_output=True, text=True, check=True, startupinfo=startupinfo
            )
            self.logger.info(f"PnPUtil output: {result.stdout.strip()}")
            return True
        except subprocess.CalledProcessError as e:
            self.logger.error(f"PnPUtil command failed: {e.stderr.strip()}")
            return False
        except FileNotFoundError:
            self.logger.error("pnputil.exe not found. This tool is required for whitelisting.")
            return False

    def disable_device(self, instance_id):
        self.logger.warning(f"Disabling unauthorized device: {instance_id}")
        self._run_pnputil(["/disable-device", instance_id])

    def enable_device(self, instance_id):
        self.logger.info(f"Enabling whitelisted device: {instance_id}")
        self._run_pnputil(["/enable-device", instance_id])


# --- Whitelist Monitoring Thread ---
class WhitelistMonitor(QThread):
    device_change_detected = pyqtSignal()

    def __init__(self, usb_manager):
        super().__init__()
        self.usb_manager = usb_manager
        self.running = False

    def run(self):
        self.running = True
        self.usb_manager.logger.info("Whitelist Monitor thread started.")
        self.enforce_whitelist()

        raw_wql = "SELECT * FROM __InstanceCreationEvent WITHIN 2 WHERE TargetInstance ISA 'Win32_PnPEntity'"
        watcher = self.usb_manager.wmi_service.watch_for(raw_wql=raw_wql)

        while self.running:
            try:
                event = watcher(timeout_ms=2000)
                if event and 'USBSTOR' in getattr(event.TargetInstance, 'PNPClass', ''):
                    self.usb_manager.logger.info("New USB storage device detected, re-enforcing whitelist.")
                    self.msleep(1000)
                    self.enforce_whitelist()
                    self.device_change_detected.emit()
            except wmi.x_wmi_timed_out:
                continue
            except Exception as e:
                self.usb_manager.logger.error(f"Error in WMI watcher: {e}")
                self.msleep(5000)

    def enforce_whitelist(self):
        config = load_config()
        if config.get("startup_state") != STATE_WHITELIST_ACTIVE:
            return

        self.usb_manager.logger.info("Enforcing whitelist policy...")
        whitelist = config.get("whitelist", [])
        connected_devices = self.usb_manager.get_connected_usb_storage_devices()

        for device in connected_devices:
            instance_id = device["pnp_device_id"]
            if instance_id in whitelist:
                self.usb_manager.enable_device(instance_id)
            else:
                self.usb_manager.disable_device(instance_id)

    def stop(self):
        self.running = False
        self.usb_manager.logger.info("Whitelist Monitor thread stopping.")


# --- GUI Components ---
class PasswordDialog(QDialog):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Password Required")
        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel("Please enter the administrator password:"))
        layout.addWidget(self.password_input)
        layout.addWidget(buttons)

    def get_password(self):
        return self.password_input.text()


class USBControlDashboard(QWidget):
    def __init__(self, usb_manager, whitelist_monitor):
        super().__init__()
        self.usb_manager = usb_manager
        self.whitelist_monitor = whitelist_monitor
        self.previous_state = STATE_DISABLED
        self.timed_access_timer = QTimer(self)
        self.timed_access_timer.setSingleShot(True)
        self.timed_access_timer.timeout.connect(self.timed_access_expired)

        self.init_ui()
        self.update_dashboard_ui()

    def init_ui(self):
        self.setWindowTitle(APP_NAME)
        self.setMinimumSize(600, 650)
        self.setWindowIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon))

        main_layout = QVBoxLayout(self)
        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs)

        self.dashboard_tab = self.create_dashboard_tab()
        self.whitelist_tab = self.create_whitelist_tab()
        self.log_tab = self.create_log_tab()

        self.tabs.addTab(self.dashboard_tab, "Dashboard")
        self.tabs.addTab(self.whitelist_tab, "Whitelist Management")
        self.tabs.addTab(self.log_tab, "Event Log")

        self.tabs.currentChanged.connect(self.on_tab_changed)

    def on_tab_changed(self, index):
        if self.tabs.tabText(index) == "Whitelist Management":
            self.refresh_whitelist_lists()

    def create_dashboard_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(15, 15, 15, 15)
        layout.setSpacing(20)

        status_card = QGroupBox("Current USB Policy")
        status_layout = QVBoxLayout(status_card)
        self.status_label = QLabel("STATUS")
        self.status_label.setFont(QFont("Segoe UI", 24, QFont.Weight.Bold))
        self.status_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status_description_label = QLabel("Description of the current policy.")
        self.status_description_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status_description_label.setWordWrap(True)
        status_layout.addWidget(self.status_label)
        status_layout.addWidget(self.status_description_label)

        controls_card = QGroupBox("Policy Controls")
        form_layout = QFormLayout(controls_card)
        form_layout.setSpacing(10)

        self.radio_enabled = QRadioButton("Enabled (Full Access)")
        self.radio_disabled = QRadioButton("Disabled (No Access)")
        self.radio_readonly = QRadioButton("Read-Only")
        self.radio_whitelist = QRadioButton("Whitelist Mode")

        self.radio_enabled.toggled.connect(lambda: self.on_policy_change(STATE_ENABLED))
        self.radio_disabled.toggled.connect(lambda: self.on_policy_change(STATE_DISABLED))
        self.radio_readonly.toggled.connect(lambda: self.on_policy_change(STATE_READ_ONLY))
        self.radio_whitelist.toggled.connect(lambda: self.on_policy_change(STATE_WHITELIST_ACTIVE))

        form_layout.addRow(self.radio_enabled)
        form_layout.addRow(self.radio_disabled)
        form_layout.addRow(self.radio_readonly)
        form_layout.addRow(self.radio_whitelist)

        timed_card = QGroupBox("Temporary Access")
        timed_layout = QHBoxLayout(timed_card)
        self.timed_access_btn = QPushButton("Enable Full Access for 15 Minutes")
        self.timed_access_btn.clicked.connect(self.grant_timed_access)
        timed_layout.addWidget(self.timed_access_btn)

        layout.addWidget(status_card)
        layout.addWidget(controls_card)
        layout.addWidget(timed_card)
        layout.addStretch()
        return tab

    def create_whitelist_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setSpacing(15)

        conn_group = QGroupBox("Currently Connected USB Storage Devices")
        conn_layout = QVBoxLayout(conn_group)
        self.connected_devices_list = QListWidget()
        self.connected_devices_list.itemDoubleClicked.connect(self.authorize_device_from_list)
        conn_layout.addWidget(QLabel("Double-click a device below to add it to the whitelist."))
        conn_layout.addWidget(self.connected_devices_list)

        white_group = QGroupBox("Authorized Devices (Whitelist)")
        white_layout = QVBoxLayout(white_group)
        self.whitelisted_devices_list = QListWidget()
        white_layout.addWidget(self.whitelisted_devices_list)
        remove_btn = QPushButton("Remove Selected Device from Whitelist")
        remove_btn.clicked.connect(self.remove_device_from_whitelist)
        white_layout.addWidget(remove_btn)

        layout.addWidget(conn_group)
        layout.addWidget(white_group)
        return tab

    def create_log_tab(self):
        tab = QWidget()
        layout = QVBoxLayout(tab)
        self.log_viewer = QTextEdit()
        self.log_viewer.setReadOnly(True)
        self.log_viewer.setFont(QFont("Consolas", 9))
        layout.addWidget(self.log_viewer)
        return tab

    def update_dashboard_ui(self):
        current_status = self.usb_manager.get_status()
        self.status_label.setText(current_status.replace("_", " "))

        for radio in [self.radio_enabled, self.radio_disabled, self.radio_readonly, self.radio_whitelist]:
            radio.blockSignals(True)

        if current_status == STATE_ENABLED:
            self.status_label.setStyleSheet("color: #4CAF50;")
            self.status_description_label.setText("All USB storage devices have full read/write access.")
            self.radio_enabled.setChecked(True)
        elif current_status == STATE_DISABLED:
            self.status_label.setStyleSheet("color: #F44336;")
            self.status_description_label.setText("All USB storage devices are blocked.")
            self.radio_disabled.setChecked(True)
        elif current_status == STATE_READ_ONLY:
            self.status_label.setStyleSheet("color: #FFC107;")
            self.status_description_label.setText("Users can read from USB drives, but cannot write to them.")
            self.radio_readonly.setChecked(True)
        elif current_status == STATE_WHITELIST_ACTIVE:
            self.status_label.setStyleSheet("color: #3F51B5;")
            self.status_description_label.setText(
                "Only authorized devices from the whitelist are allowed. All others are actively blocked.")
            self.radio_whitelist.setChecked(True)

        for radio in [self.radio_enabled, self.radio_disabled, self.radio_readonly, self.radio_whitelist]:
            radio.blockSignals(False)

    def on_policy_change(self, state):
        sender = self.sender()
        if not sender.isChecked():
            return

        self.usb_manager.set_state(state)
        self.update_dashboard_ui()

        if state == STATE_WHITELIST_ACTIVE:
            if not self.whitelist_monitor.isRunning():
                self.whitelist_monitor.start()
        else:
            if self.whitelist_monitor.isRunning():
                self.whitelist_monitor.stop()

    def grant_timed_access(self):
        self.usb_manager.logger.info("Granting timed access for 15 minutes.")
        self.previous_state = self.usb_manager.get_status()
        self.usb_manager.set_state(STATE_ENABLED)
        self.update_dashboard_ui()
        self.timed_access_btn.setText("Access Granted! Re-locking in 15:00")
        self.timed_access_btn.setDisabled(True)
        self.timed_access_timer.start(15 * 60 * 1000)

    def timed_access_expired(self):
        self.usb_manager.logger.warning("Timed access expired. Reverting to previous policy.")
        self.usb_manager.set_state(self.previous_state)
        self.update_dashboard_ui()
        self.timed_access_btn.setText("Enable Full Access for 15 Minutes")
        self.timed_access_btn.setDisabled(False)

    def refresh_whitelist_lists(self):
        self.connected_devices_list.clear()
        devices = self.usb_manager.get_connected_usb_storage_devices()
        for dev in devices:
            item = QListWidgetItem(f"{dev['caption']} ({dev['pnp_device_id']})")
            item.setData(Qt.ItemDataRole.UserRole, dev)
            self.connected_devices_list.addItem(item)

        self.whitelisted_devices_list.clear()
        config = load_config()
        for pnp_id in config.get("whitelist", []):
            self.whitelisted_devices_list.addItem(pnp_id)

    def authorize_device_from_list(self, item):
        device_data = item.data(Qt.ItemDataRole.UserRole)
        pnp_id = device_data["pnp_device_id"]

        config = load_config()
        whitelist = config.get("whitelist", [])
        if pnp_id not in whitelist:
            whitelist.append(pnp_id)
            config["whitelist"] = whitelist
            save_config(config)
            self.usb_manager.logger.info(f"Added device to whitelist: {pnp_id}")
            self.refresh_whitelist_lists()
            if self.usb_manager.get_status() == STATE_WHITELIST_ACTIVE:
                self.whitelist_monitor.enforce_whitelist()
        else:
            QMessageBox.information(self, "Already Authorized", "This device is already on the whitelist.")

    def remove_device_from_whitelist(self):
        selected_items = self.whitelisted_devices_list.selectedItems()
        if not selected_items:
            QMessageBox.warning(self, "Selection Error", "Please select a device from the whitelist to remove.")
            return

        pnp_id_to_remove = selected_items[0].text()
        reply = QMessageBox.question(self, "Confirm Removal",
                                     f"Are you sure you want to remove this device from the whitelist?\n\n{pnp_id_to_remove}",
                                     QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        if reply == QMessageBox.StandardButton.No:
            return

        config = load_config()
        whitelist = config.get("whitelist", [])
        if pnp_id_to_remove in whitelist:
            whitelist.remove(pnp_id_to_remove)
            config["whitelist"] = whitelist
            save_config(config)
            self.usb_manager.logger.warning(f"Removed device from whitelist: {pnp_id_to_remove}")
            self.refresh_whitelist_lists()
            if self.usb_manager.get_status() == STATE_WHITELIST_ACTIVE:
                self.whitelist_monitor.enforce_whitelist()

    def closeEvent(self, event):
        self.hide()
        event.ignore()


# --- Application Entry Point & Manager ---
class ApplicationManager(QObject):
    def __init__(self, app_instance):
        super().__init__()
        self.app = app_instance
        self.gui_log_handler = QtLogHandler()
        self.logger = setup_logging(self.gui_log_handler)

        self.usb_manager = USBManager(self.logger)
        self.whitelist_monitor = WhitelistMonitor(self.usb_manager)

        startup_state = load_config().get("startup_state", STATE_DISABLED)
        self.usb_manager.set_state(startup_state)

        if startup_state == STATE_WHITELIST_ACTIVE:
            self.whitelist_monitor.start()

        # Create the dashboard window FIRST
        self.dashboard = USBControlDashboard(self.usb_manager, self.whitelist_monitor)
        # THEN initialize the tray icon, which might need the dashboard
        self.init_tray_icon()

        # Connect signals
        self.gui_log_handler.log_updated.connect(self.dashboard.log_viewer.append)
        self.whitelist_monitor.device_change_detected.connect(self.dashboard.refresh_whitelist_lists)

        self.logger.info(f"{APP_NAME} started. Initial policy: {startup_state}")

    def init_tray_icon(self):
        self.icons = {
            STATE_ENABLED: self.app.style().standardIcon(QStyle.StandardPixmap.SP_DialogApplyButton),
            STATE_DISABLED: self.app.style().standardIcon(QStyle.StandardPixmap.SP_DialogCancelButton),
            STATE_READ_ONLY: self.app.style().standardIcon(QStyle.StandardPixmap.SP_MessageBoxWarning),
            STATE_WHITELIST_ACTIVE: self.app.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon),
        }
        self.tray_icon = QSystemTrayIcon(self)
        self.update_tray_icon()

        tray_menu = QMenu()
        show_action = QAction("Show Dashboard", self)
        quit_action = QAction("Quit", self)
        show_action.triggered.connect(self.show_control_panel)
        quit_action.triggered.connect(self.quit_application)
        tray_menu.addAction(show_action)
        tray_menu.addSeparator()
        tray_menu.addAction(quit_action)
        self.tray_icon.setContextMenu(tray_menu)
        self.tray_icon.show()

        self.icon_update_timer = QTimer()
        self.icon_update_timer.timeout.connect(self.update_tray_icon)
        self.icon_update_timer.start(5000)

    def update_tray_icon(self):
        status = self.usb_manager.get_status()
        self.tray_icon.setIcon(self.icons.get(status, self.icons[STATE_DISABLED]))
        self.tray_icon.setToolTip(f"{APP_NAME} - Policy: {status.replace('_', ' ')}")
        if self.dashboard.isVisible():
            self.dashboard.update_dashboard_ui()

    def show_control_panel(self):
        if self.dashboard.isVisible():
            self.dashboard.activateWindow()
            return

        dialog = PasswordDialog()
        if dialog.exec():
            entered_password = dialog.get_password()
            config = load_config()
            if hash_password(entered_password) == config.get("password_hash"):
                self.dashboard.update_dashboard_ui()
                self.dashboard.show()
                self.dashboard.activateWindow()
            else:
                QMessageBox.warning(None, "Access Denied", "Incorrect password.")
                self.logger.warning("Failed login attempt.")

    def quit_application(self):
        self.logger.info(f"{APP_NAME} shutting down.")
        if self.whitelist_monitor.isRunning():
            self.whitelist_monitor.stop()
            self.whitelist_monitor.quit()
            self.whitelist_monitor.wait(3000)
        self.app.quit()


# --- Helper Functions ---
def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()


def load_config():
    try:
        with open(CONFIG_FILE, 'r') as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return {
            "password_hash": hash_password("admin"),
            "startup_state": STATE_DISABLED,
            "whitelist": []
        }


def save_config(config_data):
    with open(CONFIG_FILE, 'w') as f:
        json.dump(config_data, f, indent=4)


def setup_logging(gui_handler):
    logger = logging.getLogger()
    if logger.hasHandlers():
        logger.handlers.clear()

    logger.setLevel(logging.INFO)

    file_handler = logging.FileHandler(LOG_FILE, mode='a', encoding='utf-8')
    file_formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
    file_handler.setFormatter(file_formatter)
    logger.addHandler(file_handler)

    gui_handler.setFormatter(logging.Formatter('%(asctime)s: %(message)s'))
    logger.addHandler(gui_handler)

    return logger


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False


if __name__ == '__main__':
    if not is_admin():
        QMessageBox.critical(None, "Permission Error",
                             "This application requires administrator privileges to function correctly. Please restart it as an administrator.")
        sys.exit(1)

    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    app.setStyleSheet(MATERIAL_STYLESHEET)

    manager = ApplicationManager(app)

    sys.exit(app.exec())
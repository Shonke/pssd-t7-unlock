#!/usr/bin/env python3
"""Samsung T5/T7 password unlock for Linux and macOS (T5 EVO excluded) (no third-party Python packages)."""
import argparse
import ctypes as C
import ctypes.util
from contextlib import closing
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import plistlib
import subprocess
import warnings
import stat
import struct
import sys
import time


class ProtocolError(Exception):
    pass


class VerificationPending(ProtocolError):
    """The command completed, but the old device connection cannot verify it."""


class DevicePermissionError(ProtocolError):
    pass


def permission_error(action, target, platform):
    """Explain actual access denial without assuming all devices require root."""
    elevated = hasattr(os, 'geteuid') and os.geteuid() == 0
    prefix = f'{action} was denied by the system: {target}.'
    if elevated:
        hint = 'Already running as root. Check device permissions, OS restrictions, and container device access.'
    else:
        hint = 'Not running as root. Try running the same command with sudo.'
    if platform == 'linux':
        hint += ' On Linux, an administrator can configure device groups/udev rules; some SG_IO commands also require CAP_SYS_RAWIO.'
    elif platform == 'darwin':
        hint += ' On macOS, USB driver capture is also subject to OS restrictions; sudo does not guarantee access.'
    return DevicePermissionError(prefix + hint)


class UsbError(ProtocolError):
    pass


class DeviceDescriptor(C.Structure):
    _fields_ = [(k, t) for k, t in (
        ('length', C.c_uint8), ('type', C.c_uint8), ('usb', C.c_uint16),
        ('cls', C.c_uint8), ('subclass', C.c_uint8), ('protocol', C.c_uint8),
        ('packet_size', C.c_uint8), ('vendor', C.c_uint16), ('product', C.c_uint16),
        ('version', C.c_uint16), ('manufacturer_index', C.c_uint8),
        ('product_index', C.c_uint8), ('serial_index', C.c_uint8), ('configs', C.c_uint8))]


class Endpoint(C.Structure):
    _fields_ = [('length', C.c_uint8), ('type', C.c_uint8), ('address', C.c_uint8),
                ('attributes', C.c_uint8), ('packet_size', C.c_uint16),
                ('interval', C.c_uint8), ('refresh', C.c_uint8), ('synch', C.c_uint8),
                ('extra', C.c_void_p), ('extra_length', C.c_int)]


class AltSetting(C.Structure):
    _fields_ = [('length', C.c_uint8), ('type', C.c_uint8), ('number', C.c_uint8),
                ('alternate', C.c_uint8), ('num_endpoints', C.c_uint8),
                ('cls', C.c_uint8), ('subclass', C.c_uint8), ('protocol', C.c_uint8),
                ('string_index', C.c_uint8), ('endpoints', C.POINTER(Endpoint)),
                ('extra', C.c_void_p), ('extra_length', C.c_int)]


class Interface(C.Structure):
    _fields_ = [('alternates', C.POINTER(AltSetting)), ('count', C.c_int)]


class Configuration(C.Structure):
    _fields_ = [('length', C.c_uint8), ('type', C.c_uint8), ('total_length', C.c_uint16),
                ('num_interfaces', C.c_uint8), ('value', C.c_uint8),
                ('string_index', C.c_uint8), ('attributes', C.c_uint8),
                ('power', C.c_uint8), ('interfaces', C.POINTER(Interface)),
                ('extra', C.c_void_p), ('extra_length', C.c_int)]


def load_libusb():
    candidates = [os.environ.get('PSSD_LIBUSB_PATH'), ctypes.util.find_library('usb-1.0'),
                  '/opt/homebrew/lib/libusb-1.0.dylib', '/usr/local/lib/libusb-1.0.dylib',
                  'libusb-1.0.so.0' if sys.platform == 'linux' else None]
    for path in candidates:
        if path:
            try:
                return C.CDLL(path)
            except OSError:
                pass
    raise UsbError('No loadable libusb found. On Linux, install libusb-1.0-0 (Debian/Ubuntu) '
                   'or libusb1 (Fedora). On macOS, run brew install libusb; '
                   'or set PSSD_LIBUSB_PATH to the dylib path. No pip installation is needed.')


class Libusb:
    def __init__(self):
        self.lib = load_libusb()
        signatures = {
            'init': (C.c_int, [C.POINTER(C.c_void_p)]),
            'exit': (None, [C.c_void_p]),
            'get_device_list': (C.c_ssize_t, [C.c_void_p, C.POINTER(C.POINTER(C.c_void_p))]),
            'free_device_list': (None, [C.POINTER(C.c_void_p), C.c_int]),
            'get_device_descriptor': (C.c_int, [C.c_void_p, C.POINTER(DeviceDescriptor)]),
            'get_bus_number': (C.c_uint8, [C.c_void_p]),
            'get_device_address': (C.c_uint8, [C.c_void_p]),
            'open': (C.c_int, [C.c_void_p, C.POINTER(C.c_void_p)]),
            'close': (None, [C.c_void_p]),
            'get_string_descriptor_ascii': (C.c_int, [C.c_void_p, C.c_uint8, C.c_void_p, C.c_int]),
            'get_active_config_descriptor': (C.c_int, [C.c_void_p, C.POINTER(C.POINTER(Configuration))]),
            'free_config_descriptor': (None, [C.POINTER(Configuration)]),
            'claim_interface': (C.c_int, [C.c_void_p, C.c_int]),
            'release_interface': (C.c_int, [C.c_void_p, C.c_int]),
            'set_interface_alt_setting': (C.c_int, [C.c_void_p, C.c_int, C.c_int]),
            'set_auto_detach_kernel_driver': (C.c_int, [C.c_void_p, C.c_int]),
            'bulk_transfer': (C.c_int, [C.c_void_p, C.c_uint8, C.c_void_p, C.c_int, C.POINTER(C.c_int), C.c_uint]),
            'control_transfer': (C.c_int, [C.c_void_p, C.c_uint8, C.c_uint8, C.c_uint16, C.c_uint16, C.c_void_p, C.c_uint16, C.c_uint]),
            'clear_halt': (C.c_int, [C.c_void_p, C.c_uint8]),
            'error_name': (C.c_char_p, [C.c_int]),
        }
        try:
            for name, (result, args) in signatures.items():
                f = getattr(self.lib, 'libusb_' + name)
                f.restype, f.argtypes = result, args
                setattr(self, name, f)
        except AttributeError as e:
            raise UsbError('This libusb version lacks a required API. Update libusb.') from e
        self.context = C.c_void_p()
        self.check(self.init(C.byref(self.context)), 'Initialize libusb')

    def check(self, rc, action):
        if rc == -3:  # LIBUSB_ERROR_ACCESS
            raise permission_error(action, 'USB interface', sys.platform)
        if rc < 0:
            name = self.error_name(rc).decode('ascii', 'replace')
            hint = ('Quit Samsung software and unmount this drive before retrying.' if rc == -6
                    else 'This operation may not be supported by libusb or the OS.' if rc == -12
                    else 'Check the device connection and interface state.')
            raise UsbError(f'{action} failed: {name} ({rc}).{hint}')
        return rc

    def close_context(self):
        if self.context:
            self.exit(self.context)
            self.context = C.c_void_p()

    def devices(self):
        items = C.POINTER(C.c_void_p)()
        count = self.check(self.get_device_list(self.context, C.byref(items)), 'Enumerate USB devices')
        try:
            for i in range(count):
                desc = DeviceDescriptor()
                rc = self.get_device_descriptor(items[i], C.byref(desc))
                if rc == -4:  # A device may disappear during enumeration.
                    continue
                self.check(rc, 'Read USB descriptor')
                yield items[i], desc
        finally:
            self.free_device_list(items, 1)

    def address(self, dev):
        return f'usb:{self.get_bus_number(dev)}:{self.get_device_address(dev)}'

    def identity(self, dev, desc):
        info = dict(device=self.address(dev), idVendor=f'{desc.vendor:04x}',
                    idProduct=f'{desc.product:04x}', product='', serial='')
        speed_api = getattr(getattr(self, 'lib', None), 'libusb_get_device_speed', None)
        if speed_api is not None:
            speed_api.restype, speed_api.argtypes = C.c_int, [C.c_void_p]
            info['connection'] = {1: '1.5 Mb/s', 2: '12 Mb/s',
                                  3: '480 Mb/s', 4: '5 Gb/s',
                                  5: '10 Gb/s'}.get(speed_api(dev), 'Unknown')
        handle = C.c_void_p()
        rc = self.open(dev, C.byref(handle))
        if rc < 0:
            info['access_error'] = self.error_name(rc).decode('ascii', 'replace')
            if rc == -3:
                info['permission_hint'] = str(permission_error('Read device details', info['device'], sys.platform))
            return info
        try:
            for name, index in (('product', desc.product_index), ('serial', desc.serial_index)):
                if index:
                    buf = C.create_string_buffer(256)
                    n = self.get_string_descriptor_ascii(handle, index, buf, 256)
                    if n >= 0:
                        info[name] = buf.raw[:n].decode('utf-8', 'replace')
        finally:
            self.close(handle)
        return info


def libusb_list_devices():
    usb = Libusb()
    try:
        return [usb.identity(dev, desc) for dev, desc in usb.devices() if desc.vendor == 0x04e8]
    finally:
        usb.close_context()


def select_bot(config):
    """Return plain values: no descriptor pointers survive free_config_descriptor."""
    for i in range(config.num_interfaces):
        interface = config.interfaces[i]
        for j in range(interface.count):
            alt = interface.alternates[j]
            if (alt.cls, alt.subclass, alt.protocol) != (8, 6, 0x50):
                continue
            endpoints = [alt.endpoints[k] for k in range(alt.num_endpoints)]
            incoming = [e.address for e in endpoints if e.attributes & 3 == 2 and e.address & 0x80]
            outgoing = [e.address for e in endpoints if e.attributes & 3 == 2 and not e.address & 0x80]
            if len(incoming) == len(outgoing) == 1:
                return alt.number, alt.alternate, incoming[0], outgoing[0]
    raise UsbError('No usable USB BOT storage interface. The libusb backend does not support direct UAS. '
                   'Try a USB 2.0 connection and run list again, or use SG_IO on Linux.')


def make_cbw(cdb, tag, size, reading):
    if not 1 <= len(cdb) <= 16 or not 0 <= size <= 0xffffffff:
        raise ValueError('Invalid BOT command or length')
    return struct.pack('<4sIIBBB16s', b'USBC', tag, size, 0x80 if reading else 0, 0, len(cdb), cdb.ljust(16, b'\0'))


def parse_csw(raw, tag, size, transferred):
    # Report only transport framing, never the data stage (which may carry a
    # password, challenge, or TCG authentication packet).
    context = f'expected_tag={tag:#010x}, requested={size}, transferred={transferred}'
    if len(raw) != 13:
        raise UsbError(f'Invalid BOT CSW length: received={len(raw)}, expected=13; {context}. '
                       'Command outcome is unknown; command was not resent.')
    signature, response_tag, residue, status = struct.unpack('<4sIIB', raw)
    problems = []
    if signature != b'USBS':
        problems.append(f'signature={signature.hex()} (expected 55534253)')
    if response_tag != tag:
        problems.append(f'tag={response_tag:#010x}')
    if residue > size:
        problems.append(f'residue={residue} exceeds requested length')
    if status > 2:
        problems.append(f'status={status} (expected 0, 1, or 2)')
    if problems:
        raise UsbError('Invalid BOT CSW: ' + ', '.join(problems) +
                       f'; {context}. Command outcome is unknown; command was not resent.')
    if status == 2:
        raise UsbError(f'BOT phase error; {context}, residue={residue}. '
                       'Reconnect the device. The command was not resent.')
    if not 0 <= transferred <= size:
        raise UsbError('BOT returned an invalid transfer length.')
    if status == 0 and size - residue != transferred:
        raise UsbError(f'BOT transfer length does not match CSW residue={residue}; {context}. '
                       'Command outcome is unknown; command was not resent.')
    return status


def ensure_usb_capture_safe(device, identity=None):
    """Fail closed before detaching storage drivers; never unmount automatically."""
    if sys.platform == 'linux':
        _, bus, address = device.split(':')
        targets = []
        for node in Path('/sys/bus/usb/devices').glob('*'):
            try:
                if (int((node / 'busnum').read_text()), int((node / 'devnum').read_text())) == (int(bus), int(address)):
                    targets.append(node.resolve())
            except (OSError, ValueError):
                continue
        if len(targets) != 1:
            raise ProtocolError('Cannot identify USB storage ownership safely; refusing capture.')
        mount_devices = {line.split()[2] for line in Path('/proc/self/mountinfo').read_text().splitlines()}
        swaps = {str(Path(line.split()[0]).resolve()) for line in Path('/proc/swaps').read_text().splitlines()[1:]}
        associated = 0
        for block in Path('/sys/class/block').glob('*'):
            if targets[0] not in block.resolve().parents:
                continue
            associated += 1
            dev = (block / 'dev').read_text().strip()
            if (dev in mount_devices or str(Path('/dev', block.name).resolve()) in swaps
                    or any((block / 'holders').iterdir())):
                raise ProtocolError(f'USB capture refused: {block.name} is mounted, used as swap, or has active holders. Unmount/deactivate it first.')
            # Exclusive block open detects claims outside this process mount namespace.
            fd = os.open('/dev/' + block.name, os.O_RDONLY | os.O_EXCL | os.O_CLOEXEC)
            os.close(fd)
        if not associated:
            raise ProtocolError('No associated block devices found; refusing capture until storage enumeration completes.')
    elif sys.platform == 'darwin':
        # Resolve the USB device to its own BSD disks before checking mounts. The
        # previous global external-disk check rejected unrelated drives (and the
        # locked drive's harmless T7_Setup volume) and made status unusable.
        def diskutil(*args):
            command = ['/usr/sbin/diskutil', *args]
            try:
                result = plist_output(command)
            except ProtocolError as e:
                raise ProtocolError(f'Cannot establish external-volume usage; refusing USB capture. '
                                    f'Command: {" ".join(command)}. Details: {e}') from e
            if not isinstance(result, dict):
                raise ProtocolError(f'Cannot establish external-volume usage; refusing USB capture. '
                                    f'Command: {" ".join(command)}. Expected a plist dictionary.')
            if result.get('Error') or result.get('ErrorMessage'):
                detail = json.dumps({k: result[k] for k in ('Error', 'ErrorMessage') if k in result},
                                    ensure_ascii=True)
                raise ProtocolError(f'Cannot establish external-volume usage; refusing USB capture. '
                                    f'Command: {" ".join(command)}. Details: {detail}')
            return result
        if identity is None:
            candidates = [item for item in libusb_list_devices() if item.get('device') == device]
            if len(candidates) != 1:
                raise ProtocolError('Cannot identify the USB device for capture safety; refusing USB capture.')
            identity = candidates[0]
        try:
            names = mac_usb_disk_names(identity)
        except (OSError, ValueError, ProtocolError) as e:
            raise ProtocolError(f'Cannot map the USB device to macOS disks; refusing USB capture. Details: {e}') from e
        if not names:
            # A locked disk may briefly have no BSD node while re-enumerating.
            raise ProtocolError('No macOS disks are associated with this USB device; refusing USB capture.')
        listing = diskutil('list', '-plist')
        targets = set(names)
        def collect_parts(node):
            name = node.get('DeviceIdentifier', '')
            if not re.fullmatch(r'disk\d+(?:s\d+)*', name):
                raise ProtocolError('Invalid disk identifier; refusing USB capture.')
            targets.add(name)
            for child in node.get('Partitions', []):
                collect_parts(child)
        disks = {node.get('DeviceIdentifier'): node for node in listing.get('AllDisksAndPartitions', [])}
        for name in names:
            if name not in disks:
                raise ProtocolError(f'Target {name} disappeared from diskutil; refusing USB capture.')
            collect_parts(disks[name])
        for name in sorted(targets):
            info = diskutil('info', '-plist', name)
            mounted = info.get('Mounted') or info.get('MountPoint')
            volume = str(info.get('VolumeName') or '')
            # macOS exposes the read-only installer partition while the data
            # partition is locked. It is safe to leave this partition mounted;
            # the capture concerns the USB interface, not its filesystem.
            setup_volume = volume.casefold() in {'t7_setup', 'samsung portable ssd'}
            if mounted and not setup_volume:
                raise ProtocolError(f'USB capture refused: volume {name} is mounted. Unmount this drive first.')
            if info.get('APFSContainerReference') or info.get('Content') == 'Apple_APFS':
                raise ProtocolError('External APFS storage is present on the target; USB capture is refused because synthesized-volume ownership is not verified. Use SG_IO on Linux.')
    else:
        raise ProtocolError('USB capture is supported only on Linux and macOS.')


class UsbScsi:
    def __init__(self, device):
        if not re.fullmatch(r'usb:\d+:\d+', device):
            raise UsbError('For libusb, use the usb:bus:address returned by list, such as usb:1:2.')
        self.usb = Libusb()
        self.handle = C.c_void_p()
        self.interface = None
        self.tag = 0
        self.failed = False
        self.original_alternate = None
        self.alternate_changed = False
        try:
            found = False
            with closing(self.usb.devices()) as devices:
                for dev, desc in devices:
                    if self.usb.address(dev) != device:
                        continue
                    if desc.vendor != 0x04e8:
                        raise UsbError('The target is not a Samsung USB device.')
                    self.identity = self.usb.identity(dev, desc)
                    reject_excluded_model(self.identity)
                    self.usb.check(self.usb.open(dev, C.byref(self.handle)), 'Open USB device')
                    config = C.POINTER(Configuration)()
                    self.usb.check(self.usb.get_active_config_descriptor(dev, C.byref(config)), 'Read active configuration')
                    try:
                        number, alternate, self.ep_in, self.ep_out = select_bot(config.contents)
                    finally:
                        self.usb.free_config_descriptor(config)
                    ensure_usb_capture_safe(device, self.identity)
                    # Read GET_INTERFACE before detaching the kernel driver. If the
                    # OS denies this request, fail before changing device ownership.
                    previous = C.c_ubyte()
                    rc = self.usb.control_transfer(self.handle, 0x81, 10, 0, number,
                                                   C.byref(previous), 1, 5000)
                    self.usb.check(rc, 'Read original alternate setting')
                    if rc != 1:
                        raise UsbError('Cannot determine original USB alternate setting; refusing capture.')
                    self.original_alternate = previous.value
                    # libusb owns detach/reattach, including init failures after claim.
                    rc = self.usb.set_auto_detach_kernel_driver(self.handle, 1)
                    if rc != -12:  # Unsupported detach can still permit an unowned interface.
                        self.usb.check(rc, 'Enable automatic kernel driver restoration')
                    self.usb.check(self.usb.claim_interface(self.handle, number), 'Claim USB storage interface')
                    self.interface = number
                    self.activate_bot(alternate)
                    found = True
                    break
            if not found:
                raise UsbError('USB address not found or changed. Run list again.')
        except BaseException:
            self.close()
            raise

    def activate_bot(self, alternate):
        # Claim/capture may reconfigure the device on Darwin. Never infer the
        # post-claim mode from GET_INTERFACE taken while the OS owned it.
        # Explicit selection establishes the mode; BOT state is reset below.
        self.alternate_changed = True  # Restore the saved mode on all failures.
        self.usb.check(self.usb.set_interface_alt_setting(self.handle, self.interface, alternate),
                       'Select BOT interface after capture')
        current = C.c_ubyte()
        rc = self.usb.control_transfer(self.handle, 0x81, 10, 0, self.interface,
                                       C.byref(current), 1, 5000)
        self.usb.check(rc, 'Verify BOT alternate setting after capture')
        if rc != 1 or current.value != alternate:
            raise UsbError(f'BOT alternate setting was not confirmed after capture: '
                           f'expected={alternate}, received={current.value if rc == 1 else "unavailable"}. '
                           'No SCSI command was sent.')
        self.bot_alternate = alternate
        self.alternate_changed = alternate != self.original_alternate
        self.initialize_bot_transport()

    def initialize_bot_transport(self):
        """Establish BOT framing after capture, before any SCSI command.

        SET_INTERFACE/GET_INTERFACE establish the alternate, not the BOT state
        machine. Use the MSC BOT reset-recovery sequence to discard an abandoned
        data/status stage left by the previous owner. This is an interface-class
        reset, not libusb_reset_device; it never replays a SCSI command.
        """
        rc = self.usb.control_transfer(self.handle, 0x21, 0xff, 0, self.interface,
                                       None, 0, 5000)
        self.usb.check(rc, 'Initialize BOT state (Mass Storage Reset)')
        if rc != 0:
            raise UsbError('Unexpected BOT reset response. No SCSI command was sent.')
        # BOT reset recovery requires clearing both endpoint halts, IN then OUT,
        # even when no stall has been reported by this process.
        self.usb.check(self.usb.clear_halt(self.handle, self.ep_in), 'Initialize BOT IN endpoint')
        self.usb.check(self.usb.clear_halt(self.handle, self.ep_out), 'Initialize BOT OUT endpoint')

    def close(self):
        if self.handle:
            if self.interface is not None:
                if getattr(self, 'alternate_changed', False):
                    rc = self.usb.set_interface_alt_setting(self.handle, self.interface, self.original_alternate)
                    self.alternate_changed = False
                    if rc < 0:
                        warnings.warn('Original USB alternate setting could not be restored. Reconnect the device before use.', RuntimeWarning)
                rc = self.usb.release_interface(self.handle, self.interface)
                self.interface = None
                if rc < 0:
                    warnings.warn('USB interface release was not confirmed; the device may have re-enumerated.', RuntimeWarning)
            self.usb.close(self.handle)
            self.handle = C.c_void_p()
        self.usb.close_context()

    def _bulk(self, endpoint, *, data=None, size=0):
        n = len(data) if data is not None else size
        buf = C.create_string_buffer(max(n, 1))
        if data is not None:
            C.memmove(buf, data, n)
        transferred = C.c_int()
        try:
            rc = self.usb.bulk_transfer(self.handle, endpoint, buf, n, C.byref(transferred), 30000)
            if not 0 <= transferred.value <= n:
                raise UsbError('libusb returned an invalid transfer length.')
            return rc, transferred.value, buf.raw[:transferred.value]
        finally:
            C.memset(buf, 0, max(n, 1))

    def command(self, cdb, *, size=0, data=None):
        if getattr(self, 'failed', False):
            raise UsbError('USB transport is invalid. Close and reopen the device; no new command was sent.')
        if not self.handle:
            raise UsbError('USB device is closed.')
        try:
            return self._command(cdb, size=size, data=data)
        except (UsbError, OSError):
            self.failed = True
            raise

    def _command(self, cdb, *, size=0, data=None):
        if data is not None and size:
            raise ValueError('Cannot read and write in the same command')
        n = len(data) if data is not None else size
        self.tag = self.tag % 0xffffffff + 1
        rc, sent, _ = self._bulk(self.ep_out, data=make_cbw(cdb, self.tag, n, data is None and bool(size)))
        self.usb.check(rc, 'Send BOT CBW')
        if sent != 31:
            raise UsbError('Incomplete BOT CBW transfer; the command was not resent.')
        transferred, result = 0, b''
        if n:
            endpoint = self.ep_out if data is not None else self.ep_in
            rc, transferred, result = self._bulk(endpoint, data=data, size=size)
            if rc == -9:  # A stalled data stage is followed by a CSW, not a retry.
                self.usb.check(self.usb.clear_halt(self.handle, endpoint), 'Clear data endpoint stall')
            else:
                self.usb.check(rc, 'Transfer BOT data')
        rc, _, csw = self._bulk(self.ep_in, size=13)
        if rc == -9:
            self.usb.check(self.usb.clear_halt(self.handle, self.ep_in), 'Clear status endpoint stall')
            rc, _, csw = self._bulk(self.ep_in, size=13)
        self.usb.check(rc, 'Receive BOT CSW')
        try:
            status = parse_csw(csw, self.tag, n, transferred)
        except UsbError as e:
            direction = 'OUT' if data is not None else 'IN' if size else 'none'
            raise UsbError(f'SCSI opcode=0x{cdb[0]:02x}, direction={direction}, '
                           f'interface={getattr(self, "interface", "unknown")}, '
                           f'bot_alternate={getattr(self, "bot_alternate", "unknown")}, '
                           f'ep_in=0x{self.ep_in:02x}, ep_out=0x{self.ep_out:02x}: {e}') from e
        if status:
            # No password retry. REQUEST SENSE only queries the failed command.
            sense = b''
            if cdb[0] != 3:
                try:
                    sense = self._command(bytes((3, 0, 0, 0, 18, 0)), size=18)
                except (UsbError, OSError) as e:
                    raise UsbError(f'SCSI command {cdb.hex()} failed; REQUEST SENSE also failed: {e}') from e
            raise UsbError(f'SCSI command {cdb.hex()} failed, sense={sense.hex()}; password was not retried.')
        if data is not None and transferred != n:
            raise UsbError('Incomplete data write; command outcome is unknown.')
        return result if data is None else b''



class SgHeader(C.Structure):
    _fields_ = [
        ('interface_id', C.c_int), ('dxfer_direction', C.c_int),
        ('cmd_len', C.c_ubyte), ('mx_sb_len', C.c_ubyte),
        ('iovec_count', C.c_ushort), ('dxfer_len', C.c_uint),
        ('dxferp', C.c_void_p), ('cmdp', C.c_void_p), ('sbp', C.c_void_p),
        ('timeout', C.c_uint), ('flags', C.c_uint), ('pack_id', C.c_int),
        ('usr_ptr', C.c_void_p), ('status', C.c_ubyte),
        ('masked_status', C.c_ubyte), ('msg_status', C.c_ubyte),
        ('sb_len_wr', C.c_ubyte), ('host_status', C.c_ushort),
        ('driver_status', C.c_ushort), ('resid', C.c_int),
        ('duration', C.c_uint), ('info', C.c_uint),
    ]


class Scsi:
    def __init__(self, device):
        if sys.platform != 'linux':
            raise ProtocolError('SG_IO requires Linux. Offline tests can run on this system.')
        if not re.fullmatch(r'/dev/sg\d+', device):
            raise ProtocolError('Specify a /dev/sgN character device, such as /dev/sg2.')
        try:
            self.fd = os.open(device, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        except PermissionError as e:
            raise permission_error('Open device', device, 'linux') from e
        self.device = device
        if not stat.S_ISCHR(os.fstat(self.fd).st_mode):
            os.close(self.fd)
            raise ProtocolError('The target is not a character device.')
        self.libc = C.CDLL(None, use_errno=True)
        self.libc.ioctl.argtypes = [C.c_int, C.c_ulong, C.c_void_p]
        self.libc.ioctl.restype = C.c_int

    def close(self):
        os.close(self.fd)

    def command(self, cdb, *, size=0, data=None):
        if data is not None and size:
            raise ValueError('Cannot read and write in the same command')
        n = len(data) if data is not None else size
        buf = C.create_string_buffer(max(n, 1))
        if data is not None:
            C.memmove(buf, data, n)
        cmd = C.create_string_buffer(cdb)
        sense = C.create_string_buffer(64)
        h = SgHeader()
        h.interface_id = ord('S')
        h.dxfer_direction = -2 if data is not None else (-3 if size else -1)
        h.cmd_len, h.mx_sb_len, h.dxfer_len = len(cdb), 64, n
        h.dxferp, h.cmdp, h.sbp = C.addressof(buf), C.addressof(cmd), C.addressof(sense)
        h.timeout = 30000
        try:
            if self.libc.ioctl(self.fd, 0x2285, C.byref(h)) < 0:
                e = C.get_errno()
                if e in (1, 13):  # EPERM / EACCES, including privileged SG_IO commands.
                    raise permission_error('Execute SG_IO command', self.device, 'linux')
                raise OSError(e, os.strerror(e))
            if h.status or h.host_status or h.driver_status or h.info & 1:
                raise ProtocolError(
                    f'SCSI command {cdb.hex()}  failed: status={h.status:#x}, '
                    f'host={h.host_status:#x}, driver={h.driver_status:#x}, '
                    f'sense={sense.raw[:h.sb_len_wr].hex()}. Password was not retried.')
            if not 0 <= h.resid <= n:
                raise ProtocolError('SG_IO returned an invalid residual length.')
            if data is not None and h.resid:
                raise ProtocolError('Command data was not fully sent; outcome is unknown.')
            return buf.raw[:n - h.resid]
        finally:
            C.memset(buf, 0, max(n, 1))


def usb_identity(device, root=Path('/sys/class/scsi_generic')):
    p = (root / Path(device).name / 'device').resolve()
    for parent in (p, *p.parents):
        if (parent / 'idVendor').exists():
            def read(name):
                f = parent / name
                return f.read_text().strip() if f.exists() else ''
            info = {k: read(k) for k in ('idVendor', 'idProduct', 'product', 'serial')}
            if (parent / 'busnum').exists() and (parent / 'devnum').exists():
                info['usb_device'] = f"usb:{int(read('busnum'))}:{int(read('devnum'))}"
            return info
    raise ProtocolError('Cannot identify the USB device through sysfs.')


def linux_usb_devices(root=Path('/sys/bus/usb/devices')):
    """Enumerate USB identities through sysfs without requiring libusb or sg."""
    result = []
    for path in sorted(root.glob('*')):
        try:
            def read(name):
                f = path / name
                return f.read_text().strip() if f.exists() else ''
            if read('idVendor').lower() != '04e8':
                continue
            info = {k: read(k) for k in ('idVendor', 'idProduct', 'product', 'serial')}
            speed = read('speed')
            info['connection'] = usb_speed_label(speed)
            address = f"usb:{int(read('busnum'))}:{int(read('devnum'))}"
            result.append(dict(info, device=address, usb_device=address))
        except (OSError, ValueError):
            continue  # A USB device may disappear during enumeration.
    return result


def linux_list_devices():
    result, covered = [], set()
    for p in sorted(Path('/sys/class/scsi_generic').glob('sg*')):
        try:
            device = '/dev/' + p.name
            if not Path(device).exists():
                continue
            info = usb_identity(device)
            if info['idVendor'].lower() == '04e8':
                result.append(dict(device=device, **info))
                if info.get('usb_device'):
                    covered.add(info['usb_device'])
        except (OSError, ProtocolError):
            continue
    # Use a USB address only for drives without a usable sg node. Keep enumeration
    # independent of libusb installation, and defer dependency checks until open.
    usb_devices = linux_usb_devices()
    for item in result:
        match = next((usb for usb in usb_devices if usb['device'] == item.get('usb_device')), None)
        if match and match.get('connection'):
            item['connection'] = match['connection']
    result.extend(info for info in usb_devices if info['device'] not in covered)
    return result


def legacy_cdb(command, write=False):
    # Exact ATA PASS THROUGH(16) layout in c.b.a.h.e.a(ByteBuffer, byte[], int).
    return bytes((0x85, 0x0a if write else 0x08, 0x06 if write else 0x0e,
                  0, 0xd6 if write else 0xd5, 0, 1, 0, command,
                  0, 0x4f, 0, 0xc2, 0, 0xb0, 0))


def legacy_info(scsi):
    data = scsi.command(legacy_cdb(0xc8), size=512)
    if len(data) != 512 or data[0] not in (2, 3, 4):
        raise ProtocolError('Invalid legacy status response or unsupported device state.')
    return data, {'protocol': 'legacy', 'mode': data[0],
                  'locked': data[0] == 4, 'locking_enabled': data[0] != 2, 'challenge_response': data[32:36] == b'PSSD'}


def password_bytes(password):
    # The official UI specifies 4–16 characters. ASCII avoids Java char/byte ambiguity.
    if not 4 <= len(password) <= 16 or any(not 32 <= ord(c) <= 126 for c in password):
        raise ProtocolError('Passwords must contain 4-16 printable ASCII characters. Leading and trailing spaces are preserved.')
    return password.encode('ascii')


def read_password():
    """An explicitly supplied environment password never falls back to a prompt."""
    if 'PSSD_T7_PASSWORD' in os.environ:
        password = os.environ['PSSD_T7_PASSWORD']
    else:
        if not sys.stdin.isatty():
            raise ProtocolError('No interactive terminal. Set PSSD_T7_PASSWORD to unlock without prompting.')
        password = getpass.getpass('SSD password: ')
    password_bytes(password)
    return password


def legacy_payload(password, challenge=None):
    raw = password_bytes(password)
    data = bytearray(512)
    if challenge is None:
        data[:len(raw)] = raw
    else:
        if len(challenge) != 512:
            raise ProtocolError('The challenge response must be 512 bytes.')
        first = hashlib.sha256(raw.ljust(32, b'\0') + challenge[48:64]).digest()
        data[32:64] = hashlib.sha256(first + challenge[:32]).digest()
    return bytes(data)


def unlock_legacy(scsi, info):
    if not info['locked']:
        report_unlock_skipped(info)
        return
    password = read_password()
    challenge = scsi.command(legacy_cdb(0xd7), size=512) if info['challenge_response'] else None
    payload = legacy_payload(password, challenge)
    # c.b.a.h.c.b(String) unlocks (C6); d(String) only validates (D6).
    try:
        scsi.command(legacy_cdb(0xc6, True), data=payload)
    except (OSError, ProtocolError) as e:
        raise VerificationPending('Unlock transfer outcome is unknown; verify state without resending the password.') from e
    verify_legacy(scsi)


def verify_legacy(scsi):
    try:
        _, info = legacy_info(scsi)
    except (OSError, ProtocolError) as e:
        raise VerificationPending('Unlock command sent, but the device may have re-enumerated. Unlock is not yet confirmed. '
                            'Run status again and check the system disk list. Details: ' + str(e)) from e
    if info['locked']:
        raise ProtocolError('The device is still locked; the password may be incorrect. No retry was attempted.')
    print('Device confirmed unlocked. Use lsblk on Linux or diskutil list on macOS to view the data volume.')


def uint(value):
    if value < 0:
        raise ValueError('unsigned')
    if value < 64:
        return bytes((value,))
    n = 1 if value < 256 else 2 if value < 65536 else 4 if value < 2**32 else 8
    return bytes((0x80 | n,)) + value.to_bytes(n, 'big')


def atom(data):
    n = len(data)
    if n < 16:
        return bytes((0xa0 | n,)) + data
    if n < 2048:
        return bytes((0xd0 | (n >> 8), n & 255)) + data
    raise ValueError('atom too large')


def uid(hex_string):
    return atom(bytes.fromhex(hex_string))


def call(obj, method, args):
    return b'\xf8' + uid(obj) + uid(method) + b'\xf0' + args + b'\xf1\xf9\xf0\0\0\0\xf1'


def named(key, value):
    return b'\xf2' + uint(key) + value + b'\xf3'


def packet(body, comid, hsn=0, tsn=0):
    padded = body + bytes((-len(body)) % 4)
    # Header fields are network order. Session IDs are integers, not raw memory bytes.
    sub = bytes(6) + struct.pack('>HI', 0, len(body)) + padded
    pkt = struct.pack('>IIIHHII', tsn, hsn, 0, 0, 0, 0, len(sub)) + sub
    com = struct.pack('>IHHIII', 0, comid, 0, 0, 0, len(pkt)) + pkt
    return com.ljust(2048, b'\0')  # Android library sends its entire 2048-byte buffer.


def tokens(data):
    out, pos = [], 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        if b >= 0xf0:
            out.append(('token', b))
            continue
        if b < 0x80:
            if b & 0x40:
                raise ProtocolError('Signed tiny atoms are not supported.')
            out.append(b)
            continue
        if b < 0xc0:
            n, binary, signed = b & 15, bool(b & 0x20), bool(b & 0x10)
        elif b < 0xe0:
            if pos >= len(data):
                raise ProtocolError('Truncated medium atom.')
            n, binary, signed = ((b & 7) << 8) | data[pos], bool(b & 0x10), bool(b & 8)
            pos += 1
        else:
            raise ProtocolError('Unsupported TCG atom.')
        if pos + n > len(data) or signed:
            raise ProtocolError('Truncated or unsupported TCG atom.')
        raw = data[pos:pos+n]
        pos += n
        out.append(raw if binary else int.from_bytes(raw, 'big'))
    return out


def response(data, comid):
    if len(data) < 56:
        raise ProtocolError('Truncated TCG response header.')
    cid, ext, outstanding, minimum, clen = struct.unpack_from('>HHIII', data, 4)
    plen = struct.unpack_from('>I', data, 40)[0]
    slen = struct.unpack_from('>I', data, 52)[0]
    if cid != comid or ext or outstanding or minimum:
        raise ProtocolError('TCG ComID mismatch or fragmented response required.')
    if not (36 <= clen <= len(data)-20 and 12 <= plen <= clen-24 and 0 < slen <= plen-12):
        raise ProtocolError('Invalid TCG response length.')
    tsn, hsn = struct.unpack_from('>II', data, 20)
    return tokens(data[56:56+slen]), hsn, tsn


def check_status(items):
    tail = [('token', 0xf0), 0, 0, 0, ('token', 0xf1)]
    if items[-5:] != tail or ('token', 0xf9) not in items[:-5]:
        # Do not echo response atoms: they could contain credentials.
        code = items[-4] if len(items) >= 5 and isinstance(items[-4], int) else 'missing'
        raise ProtocolError(f'TCG method failed, status={code}. Password was not retried.')


def tcg_cdb(write, protocol, comid, size):
    # Native macOS encoder at 0x1004ffd30 uses REV then stores on little-endian ARM64.
    # This produces the big-endian SCSI allocation/transfer length on the wire.
    # Android 1.7.2 instead reverses size before Java's BIG_ENDIAN putInt (LE wire).
    # Keep this field isolated for hardware comparison; see analysis/MACOS_CROSSCHECK.md.
    return bytes((0xb5 if write else 0xa2, protocol)) + struct.pack('>H', comid) + bytes(2) + struct.pack('>I', size) + bytes(2)


def tcg_read(scsi, protocol, comid, size=2048):
    return scsi.command(tcg_cdb(False, protocol, comid, size), size=size)


def tcg_info(scsi):
    data = tcg_read(scsi, 1, 1)
    if len(data) < 48:
        raise ProtocolError('TCG Discovery response is too short.')
    end = struct.unpack_from('>I', data)[0] + 4
    if not 48 <= end <= len(data):
        raise ProtocolError('Invalid TCG Discovery length.')
    info = {'protocol': 'tcg', 'features': []}
    pos = 48
    while pos < end:
        if pos + 4 > end:
            raise ProtocolError('Truncated TCG feature.')
        code, version, n = struct.unpack_from('>HBB', data, pos)
        part = data[pos+4:pos+4+n]
        if pos + 4 + n > end:
            raise ProtocolError('Truncated TCG feature data.')
        info['features'].append(f'{code:04x}')
        if code == 2 and n >= 1:
            info.update(locking_supported=bool(part[0] & 1),
                        locking_enabled=bool(part[0] & 2), locked=bool(part[0] & 4))
        if code in (0x200, 0x203) and n >= 4:
            info['comid'] = int.from_bytes(part[:2], 'big')
        pos += 4 + n
    if 'comid' not in info or 'locked' not in info:
        raise ProtocolError('Opal 1/2 and Locking features are required; this device is not supported.')
    return info


class TcgSession:
    def __init__(self, scsi, comid):
        self.scsi, self.comid = scsi, comid
        self.hsn, self.tsn = 0, 0
        self.opened = False

    def exchange(self, body, status=True):
        data = packet(body, self.comid, self.hsn, self.tsn)
        self.scsi.command(tcg_cdb(True, 1, self.comid, len(data)), data=data)
        deadline = time.monotonic() + 30
        while True:
            raw = tcg_read(self.scsi, 1, self.comid)
            if len(raw) >= 20:
                outstanding, minimum, length = struct.unpack_from('>III', raw, 8)
                if outstanding and not minimum and not length:
                    if time.monotonic() >= deadline:
                        raise ProtocolError('Timed out waiting for a TCG response.')
                    time.sleep(0.05)
                    continue
            items, hsn, tsn = response(raw, self.comid)
            if self.opened and (hsn, tsn) != (self.hsn, self.tsn):
                raise ProtocolError('TCG session ID mismatch.')
            if status:
                check_status(items)
            return items

    def start(self, password):
        args = (uint(105) + uid('0000020500000002') + uint(1)
                + named(0, atom(password_bytes(password)))
                + named(3, uid('0000000900010001')))
        items = self.exchange(call('00000000000000ff', '000000000000ff02', args))
        # SyncSession: CALL SMUID SyncSession STARTLIST HSN TSN ENDLIST ...
        if (len(items) < 12 or items[:4] != [('token', 0xf8), bytes.fromhex('00000000000000ff'),
                                          bytes.fromhex('000000000000ff03'), ('token', 0xf0)]
                or items[4] != 105 or not isinstance(items[5], int) or not items[5]):
            raise ProtocolError('Invalid SyncSession response.')
        self.hsn, self.tsn, self.opened = items[4], items[5], True

    def close(self):
        if self.opened:
            self.opened = False
            items = self.exchange(b'\xfa', status=False)
            if items != [('token', 0xfa)]:
                raise ProtocolError('Invalid EndSession response.')


def unlock_tcg(scsi, info):
    if not info['locked']:
        report_unlock_skipped(info)
        return
    session = TcgSession(scsi, info['comid'])
    session.start(read_password())
    transaction = False
    try:
        # Samsung library expects the transaction commands to be echoed.
        if session.exchange(b'\xfb\0', status=False) != [('token', 0xfb), 0]:
            raise ProtocolError('Invalid StartTransaction response.')
        transaction = True
        session.exchange(call('0000080300000001', '0000000600000017',
                              named(1, b'\xf0' + named(2, uint(1)) + b'\xf1')))
        session.exchange(call('0000080200000001', '0000000600000017',
                              named(1, b'\xf0' + named(7, uint(0)) + named(8, uint(0)) + b'\xf1')))
        session.exchange(call('0000100100000000', '0000000600000017',
                              named(0, uint(2)) + named(1, atom(b'\x03'))))
        transaction = False  # Commit may succeed even if its response is lost. Never roll it back blindly.
        try:
            if session.exchange(b'\xfc\0', status=False) != [('token', 0xfc), 0]:
                raise ProtocolError('Invalid commit response.')
        except (OSError, ProtocolError) as e:
            raise VerificationPending('Transaction commit outcome is unknown; verify state without retrying.') from e
    except BaseException:
        if transaction:
            try:
                session.exchange(b'\xfc\x01', status=False)
            except (OSError, ProtocolError):
                print('Warning: rollback was not confirmed. Read the device status again.', file=sys.stderr)
        raise
    finally:
        if isinstance(sys.exc_info()[1], VerificationPending):
            print('Session outcome is unknown; no further TCG commands were sent.', file=sys.stderr)
        elif sys.exc_info()[0] is not None:
            try:
                session.close()
            except (OSError, ProtocolError):
                print('Warning: TCG session closure was not confirmed.', file=sys.stderr)
        else:
            try:
                session.close()
            except (OSError, ProtocolError) as e:
                raise VerificationPending('Transaction committed; device reconnection may have interrupted EndSession.') from e
    try:
        after = tcg_info(scsi)
    except (OSError, ProtocolError) as e:
        raise VerificationPending('Transaction committed, but re-enumeration may prevent unlock verification. '
                            'Run status again and check the system disk list. Details: ' + str(e)) from e
    if after['locked']:
        raise ProtocolError('Transaction committed, but the device still reports locked.')
    print('Device confirmed unlocked. Use lsblk on Linux or diskutil list on macOS to view the data volume.')


def list_devices():
    """Enumerate Samsung USB devices without claiming a storage interface."""
    if sys.platform == 'linux':
        return linux_list_devices()
    if sys.platform == 'darwin':
        return libusb_list_devices()
    raise ProtocolError('Only Linux and macOS are supported.')


def open_transport(device):
    if sys.platform not in ('linux', 'darwin'):
        raise ProtocolError('Only Linux and macOS are supported.')
    if device.startswith('usb:'):
        return UsbScsi(device)
    if sys.platform == 'linux':
        return Scsi(device)
    raise ProtocolError('On macOS, use a usb:bus:address returned by list.')


def transport_identity(device, transport):
    return transport.identity if device.startswith('usb:') else usb_identity(device)


def reject_excluded_model(identity, model=''):
    """T5 EVO must never reach capture or vendor protocol commands."""
    try:
        pid = int(identity.get('idProduct', ''), 16)
    except ValueError:
        pid = None
    names = (identity.get('product', ''), model)
    if pid in (0x6200, 0x6201) or any(
            re.search(r'\bt5[\s_-]*evo\b', name, re.IGNORECASE) for name in names):
        raise ProtocolError('Samsung T5 EVO is explicitly unsupported. No unlock commands were sent.')


def select_protocol(identity, requested):
    reject_excluded_model(identity)
    if requested != 'auto':
        return requested
    try:
        pid = int(identity['idProduct'], 16)
    except (KeyError, ValueError) as e:
        raise ProtocolError('Cannot read the USB PID; specify --protocol explicitly.') from e
    if pid in (0x4001, 0x4002, 0x61fb, 0x61fc):
        return 'tcg'
    if pid in (0x61f5, 0x61f6, 0x4003, 0x4004):
        return 'legacy'
    raise ProtocolError(f'Unknown USB PID {pid:04x}; specify --protocol explicitly.')


def probe_device(scsi, identity, protocol='auto'):
    """Validate device identity and read protocol status; never submits a password."""
    if identity.get('idVendor', '').lower() != '04e8':
        raise ProtocolError('The target is not a Samsung USB device.')
    reject_excluded_model(identity)
    inquiry = scsi.command(bytes((0x12, 0, 0, 0, 96, 0)), size=96)
    model = inquiry[8:36].decode('ascii', 'replace').strip()
    reject_excluded_model(identity, model)
    if len(inquiry) < 36 or 'samsung' not in model.lower() or not re.search(r'\bt[57]\b', model, re.IGNORECASE):
        raise ProtocolError('SCSI INQUIRY did not identify a supported Samsung T5/T7. Stopping.')
    selected = select_protocol(identity, protocol)
    info = legacy_info(scsi)[1] if selected == 'legacy' else tcg_info(scsi)
    return dict(identity, model=model, **info)


def report_unlock_skipped(info):
    reason = ('password protection is disabled' if info.get('locking_enabled') is False
              else 'the device is already unlocked')
    print(f'Skipping unlock: {reason}. No password or unlock command is needed.')


def wait_for_unlocked_device(identity, protocol, timeout=10):
    """Reopen only an unambiguously identified drive; never replay authentication."""
    serial = identity.get('serial')
    if not serial:
        raise VerificationPending('Cannot verify a reattached drive without its serial number. '
                                  'Run list and status again; unlock has not been confirmed.')
    print('Waiting for the drive to reconnect and expose its data volume...')
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        matches = [item for item in list_devices()
                   if item.get('serial') == serial and item.get('idVendor') == identity.get('idVendor')]
        if len(matches) > 1:
            raise VerificationPending('Multiple devices have the same serial number; select the drive manually.')
        if matches and matches[0]['device'].startswith('usb:'):
            raise VerificationPending('The drive reappeared, but verifying through libusb would capture its storage interface again. No capture was attempted. Unlock is not confirmed; inspect the data volume using the OS disk tools.')
        if matches:
            transport = None
            try:
                transport = open_transport(matches[0]['device'])
                current = transport_identity(matches[0]['device'], transport)
                if current.get('serial') != serial:
                    raise VerificationPending('Device identity changed during reconnection.')
                info = probe_device(transport, current, protocol)
                if not info['locked']:
                    print('Reattached device confirmed unlocked. Use lsblk or diskutil list to view the data volume.')
                    return info
            except DevicePermissionError:
                raise
            except (OSError, ProtocolError):
                pass  # Read-only verification can wait while the drive re-enumerates.
            finally:
                if transport is not None:
                    transport.close()
        time.sleep(0.5)
    raise VerificationPending('Unlock verification timed out after reconnection. '
                              'Run list and status again. No password was retried.')


TCG_FEATURE_NAMES = {
    '0001': 'TPer (Trusted Peripheral)',
    '0002': 'Locking (locking capabilities)',
    '0003': 'Geometry (block geometry)',
    '0100': 'Enterprise SSC',
    '0200': 'Opal SSC 1.0',
    '0201': 'Single User Mode',
    '0202': 'DataStore (data tables)',
    '0203': 'Opal SSC 2.0',
    '0301': 'Opalite SSC',
    '0302': 'Pyrite SSC 1.0',
    '0303': 'Pyrite SSC 2.0',
    '0304': 'Ruby SSC',
    '0402': 'Block SID Authentication',
}


def print_device_status(info):
    """Present security state without changing the protocol result used by callers."""
    def safe(value):
        return json.dumps(str(value), ensure_ascii=False)[1:-1]

    def row(label, value):
        print(f'  {label:<20} {safe(value)}')

    def boolean(key):
        value = info.get(key)
        return 'Yes' if value is True else 'No' if value is False else 'Unknown'

    print('Device information:')
    for label, key in (('Address', 'device'), ('Product', 'product'),
                       ('Model', 'model'), ('Serial', 'serial')):
        row(label, info.get(key) or 'Unknown')
    row('USB VID:PID', f'{info.get("idVendor", "????")}:{info.get("idProduct", "????")}')
    print('Security status:')
    row('Protocol', str(info.get('protocol', 'unknown')).upper())
    if 'locking_supported' in info:
        row('Locking supported', boolean('locking_supported'))
    row('Password protection', 'Enabled' if info.get('locking_enabled') is True else
        'Disabled' if info.get('locking_enabled') is False else 'Unknown')
    row('State', 'Locked' if info.get('locked') is True else
        'Unlocked' if info.get('locked') is False else 'Unknown')
    if 'comid' in info:
        row('ComID', f'{info["comid"]} (0x{info["comid"]:04x})')
    if 'mode' in info:
        row('Legacy mode', info['mode'])
    if 'challenge_response' in info:
        row('Challenge-response', boolean('challenge_response'))
    if 'features' in info:
        print('TCG features (advertised capabilities):')
        for code in info['features']:
            print(f'  0x{safe(code)}  {TCG_FEATURE_NAMES.get(code, "Unknown feature")}')


def inspect_device(device, protocol='auto', *, unlock=False):
    """Own the transport, then verify any replacement connection after closing it."""
    identity = usb_identity(device) if sys.platform == 'linux' and not device.startswith('usb:') else None
    if identity is not None and identity.get('idVendor', '').lower() != '04e8':
        raise ProtocolError('The target is not a Samsung USB device.')
    if identity is not None:
        reject_excluded_model(identity)
    scsi = open_transport(device)
    pending = False
    try:
        if identity is None:
            identity = scsi.identity
        try:
            info = probe_device(scsi, identity, protocol)
        except (OSError, ProtocolError) as e:
            raise ProtocolError(f'Device probe failed before password entry/authentication: {e}') from e
        print_device_status(info)
        if unlock:
            if not info['locked']:
                report_unlock_skipped(info)
            else:
                handler = unlock_legacy if info['protocol'] == 'legacy' else unlock_tcg
                try:
                    handler(scsi, info)
                except VerificationPending:
                    pending = True
    finally:
        scsi.close()
    if pending:
        return wait_for_unlocked_device(identity, info['protocol'])
    return info


def resolve_serial(serial, devices=None):
    """Resolve an exact serial to one current address; never choose a duplicate."""
    candidates = list_devices() if devices is None else devices
    matches = [item for item in candidates if item.get('serial') == serial]
    if len(matches) != 1:
        raise ProtocolError(f'Expected one device with serial {json.dumps(serial)}; found {len(matches)}. '
                            'Run list to check connected devices.')
    return matches[0]['device']


def select_device(devices=None, *, prefer_serial=False):
    """Ask the user to choose a device; never select one implicitly."""
    candidates = list_devices() if devices is None else devices
    if not candidates:
        raise ProtocolError('No Samsung USB devices found. Connect the drive and retry; on Linux, check USB passthrough and sysfs access.')
    if not sys.stdin.isatty():
        addresses = ', '.join(item['device'] for item in candidates)
        raise ProtocolError(f'Not an interactive terminal. Specify --serial, --device or --all. Candidates: {addresses}')
    print('Select a device:', file=sys.stderr)
    for index, item in enumerate(candidates, 1):
        product = item.get('product') or 'Unknown model'
        serial = item.get('serial') or 'Unknown'
        # Treat USB descriptor strings as untrusted display data (escape controls).
        label = json.dumps(product, ensure_ascii=False)
        serial_label = json.dumps(serial, ensure_ascii=False)
        print(f"  {index}. {item['device']}  Model: {label}  Serial: {serial_label}"
              f"  USB {item.get('idVendor', '?')}:{item.get('idProduct', '?')}", file=sys.stderr)
        if item.get('permission_hint'):
            print('     ' + item['permission_hint'], file=sys.stderr)
    while True:
        print(f'Enter a number [1-{len(candidates)}], or q to quit: ', end='', file=sys.stderr, flush=True)
        answer = input().strip()
        if answer.lower() == 'q':
            raise ProtocolError('Device selection cancelled. No device commands were sent.')
        if answer.isascii() and answer.isdigit() and len(answer) <= len(str(len(candidates))):
            index = int(answer)
            if 1 <= index <= len(candidates):
                selected = candidates[index - 1]
                if prefer_serial and selected.get('serial'):
                    return resolve_serial(selected['serial'])
                return selected['device']
        print('Invalid selection. Try again.', file=sys.stderr)


def system_output(command):
    """Read structured system metadata without a shell or storage-interface capture."""
    try:
        return subprocess.run(command, check=True, capture_output=True, timeout=10).stdout
    except FileNotFoundError as e:
        raise ProtocolError(f'Required system tool is missing: {command[0]}. '
                            'On Linux, install util-linux for lsblk.') from e
    except (OSError, subprocess.SubprocessError) as e:
        detail = ''
        if isinstance(e, subprocess.CalledProcessError):
            stderr = (e.stderr or b'').decode('utf-8', 'replace').strip()
            detail = f' Exit code {e.returncode}; stderr={stderr[:500]!r}.'
            # diskutil commonly reports failures on stdout as a plist, leaving
            # stderr empty. Extract only error fields, not the full disk report.
            if command[0] == '/usr/sbin/diskutil' and e.stdout:
                try:
                    report = plistlib.loads(e.stdout)
                    if isinstance(report, dict):
                        errors = {k: report[k] for k in ('Error', 'ErrorMessage') if k in report}
                        if errors:
                            detail += ' ' + json.dumps(errors, ensure_ascii=True)
                except (ValueError, plistlib.InvalidFileException):
                    detail += f' stdout={e.stdout[:500]!r}.'
        else:
            detail = f' {e}'
        raise ProtocolError(f'Could not read disk metadata using {command[0]}.{detail}') from e


def linux_disk_names(device, usb_root=Path('/sys/bus/usb/devices'),
                     block_root=Path('/sys/class/block'), sg_root=Path('/sys/class/scsi_generic')):
    """Associate whole disks by sysfs ancestry, never by approximate model names."""
    if device.startswith('usb:'):
        _, bus, address = device.split(':')
        targets = []
        for node in usb_root.glob('*'):
            try:
                if (int((node / 'busnum').read_text()), int((node / 'devnum').read_text())) == (int(bus), int(address)):
                    targets.append(node.resolve())
            except (OSError, ValueError):
                continue
        if len(targets) != 1:
            raise ProtocolError('Cannot uniquely map the USB address to disk metadata.')
        target = targets[0]
    else:
        if not re.fullmatch(r'/dev/sg\d+', device):
            raise ProtocolError('Invalid Linux device address.')
        target = (sg_root / Path(device).name / 'device').resolve(strict=True)
    return sorted(node.name for node in block_root.glob('*')
                  if not (node / 'partition').exists() and target in node.resolve().parents)


def linux_storage_info(device, *, include_mounts=True):
    names = linux_disk_names(device)
    if not names:
        return {'disks': [], 'note': 'No associated block disks are currently visible to the OS.'}
    raw = system_output(['lsblk', '--json', '--bytes', '--tree', '--output',
                         'NAME,PATH,TYPE,SIZE,FSTYPE,LABEL' + (',MOUNTPOINTS' if include_mounts else ''),
                         *('/dev/' + name for name in names)])
    try:
        data = json.loads(raw)
        disks = data['blockdevices']
        if not isinstance(disks, list):
            raise ValueError('Invalid blockdevices')
    except (ValueError, KeyError, TypeError) as e:
        raise ProtocolError('Invalid JSON returned by lsblk.') from e
    def normalize(node):
        return dict(name=node.get('path') or node.get('name', '?'),
                    type=node.get('type') or 'unknown', size_bytes=node.get('size'),
                    filesystem=node.get('fstype') or 'unknown', label=node.get('label') or '',
                    mountpoints=[p for p in (node.get('mountpoints') or []) if p],
                    children=[normalize(child) for child in node.get('children', [])])
    return {'disks': [normalize(node) for node in disks]}


def plist_output(command):
    try:
        return plistlib.loads(system_output(command))
    except (ValueError, plistlib.InvalidFileException) as e:
        raise ProtocolError(f'Invalid plist returned by {command[0]}.') from e


def mac_usb_node(registry, identity):
    """Match one USB subtree by serial and VID/PID."""
    serial = identity.get('serial')
    if not serial:
        raise ProtocolError('A USB serial number is required to map macOS disk metadata safely.')
    matches = []
    def walk(nodes):
        for node in nodes:
            if not isinstance(node, dict):
                continue
            registry_serial = node.get('USB Serial Number', '')
            if isinstance(registry_serial, bytes):
                registry_serial = registry_serial.decode('utf-8', 'replace')
            if (str(registry_serial).strip(' \x00') == serial.strip(' \x00')
                    and node.get('idVendor') == int(identity['idVendor'], 16)
                    and node.get('idProduct') == int(identity['idProduct'], 16)):
                matches.append(node)
                continue  # Some drivers repeat USB identity on descendant nodes.
            walk(node.get('IORegistryEntryChildren', []))
    walk(registry)
    if len(matches) != 1:
        raise ProtocolError(f'Expected one USB registry node for the selected serial/VID/PID; found {len(matches)}.')
    return matches[0]


def mac_disk_names(registry, identity):
    target = mac_usb_node(registry, identity)
    names = set()
    def collect(node):
        name = node.get('BSD Name', '')
        if re.fullmatch(r'disk\d+', name):
            names.add(name)
        for child in node.get('IORegistryEntryChildren', []):
            collect(child)
    collect(target)
    return sorted(names)



def mac_usb_disk_names(identity):
    """Read USB subtrees instead of serializing the entire IOService registry.

    IOUSBHostDevice is used by current macOS; IOUSBDevice covers older drivers.
    -r retains descendants, including the IOMedia nodes with BSD disk names.
    """
    failures = []
    for usb_class in ('IOUSBHostDevice', 'IOUSBDevice'):
        try:
            registry = plist_output(['/usr/sbin/ioreg', '-a', '-l', '-r', '-c', usb_class])
            names = mac_disk_names(registry, identity)
            if names:
                return names
            failures.append(f'{usb_class}: matched USB device has no BSD disk descendants')
        except (OSError, ValueError, ProtocolError) as e:
            failures.append(f'{usb_class}: {e}')
    raise ProtocolError('USB registry lookup failed. ' + '; '.join(failures))


def mac_storage_info(device, identity=None):
    identities = [identity] if identity is not None else [item for item in libusb_list_devices() if item['device'] == device]
    if len(identities) != 1:
        raise ProtocolError('USB device address changed; run list again.')
    names = mac_usb_disk_names(identities[0])
    if not names:
        return {'disks': [], 'note': 'No associated block disks are currently visible to the OS.'}
    listing = plist_output(['/usr/sbin/diskutil', 'list', '-plist'])
    physical = {node['DeviceIdentifier']: node for node in listing.get('AllDisksAndPartitions', [])}
    def normalize(node, kind):
        name = node['DeviceIdentifier']
        if not re.fullmatch(r'disk\d+(?:s\d+)*', name):
            raise ProtocolError('Invalid BSD disk identifier in disk metadata.')
        info = plist_output(['/usr/sbin/diskutil', 'info', '-plist', name])
        filesystem = info.get('FilesystemType') or info.get('FilesystemName') or 'unknown'
        # Partition Content describes a partition type, not a detected filesystem.
        return dict(name='/dev/' + name, type=kind,
                    size_bytes=info.get('TotalSize', node.get('Size')),
                    filesystem=filesystem, label=info.get('VolumeName') or node.get('VolumeName') or '',
                    partition_type=info.get('Content') or node.get('Content') or '',
                    mountpoints=[info['MountPoint']] if info.get('MountPoint') else [],
                    children=[normalize(child, 'partition') for child in node.get('Partitions', [])])
    disks = [normalize(physical[name], 'disk') for name in names if name in physical]
    # diskutil lists synthesized APFS containers separately. Attach them only when
    # every physical store belongs to the selected drive (avoid unrelated volumes).
    selected_parts = set()
    def identifiers(node):
        selected_parts.add(node['name'][5:])
        for child in node['children']:
            identifiers(child)
    for disk in disks:
        identifiers(disk)
    for node in listing.get('AllDisksAndPartitions', []):
        stores = node.get('APFSPhysicalStores') or []
        store_ids = {store.get('DeviceIdentifier') for store in stores}
        if store_ids and store_ids <= selected_parts:
            container = normalize(node, 'apfs-container')
            container['children'] = [normalize(volume, 'apfs-volume') for volume in node.get('APFSVolumes', [])]
            disks.append(container)
    return {'disks': disks, 'note': 'APFS volumes share container capacity; volume sizes are not additive.'}


def storage_info(device):
    if sys.platform == 'linux':
        return linux_storage_info(device)
    if sys.platform == 'darwin':
        return mac_storage_info(device)
    raise ProtocolError('Disk metadata is supported only on Linux and macOS.')


def format_size(value):
    try:
        size = int(value)
        if size < 0:
            return '?'
    except (TypeError, ValueError):
        return '?'
    number = float(size)
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'):
        if number < 1024 or unit == 'PiB':
            return f'{number:.1f} {unit}'
        number /= 1024


def print_storage_info(device):
    """Metadata failures do not suppress the separate security-status query."""
    try:
        info = storage_info(device)
    except (OSError, ProtocolError) as e:
        print(f'Disk information unavailable: {e}', file=sys.stderr)
        return
    print('Disk information (currently exposed by the OS):')
    print(f'{"NAME":<26} {"TYPE":<16} {"SIZE":>12}  {"FILESYSTEM":<12} LABEL / MOUNTS')
    def safe(value):
        return json.dumps(str(value), ensure_ascii=True)[1:-1]
    def row(node, depth=0):
        name = '  ' * depth + safe(node['name'])
        detail = safe(node.get('label', ''))
        mounts = ', '.join(safe(p) for p in node.get('mountpoints', []))
        print(f'{name:<26} {safe(node["type"]):<16} {format_size(node.get("size_bytes")):>12}  '
              f'{safe(node.get("filesystem", "unknown")):<12} {detail} {mounts}')
        for child in node.get('children', []):
            row(child, depth + 1)
    for disk in info['disks']:
        row(disk)
    if info.get('note'):
        print(info['note'])
    print('A locked drive may expose only its software volume; hidden data partitions cannot be inspected until unlocked.')


def show_status(device=None, protocol='auto'):
    """Report all candidates by default; isolate per-device failures."""
    if device:
        try:
            matches = [item for item in list_devices() if item['device'] == device]
        except (OSError, ProtocolError) as e:
            print(f'Device details unavailable: {e}', file=sys.stderr)
            matches = []
        devices = matches or [{'device': device}]
    else:
        devices = list_devices()
    if not devices:
        print('No Samsung USB devices found.')
        return
    print_device_list(enrich_list_devices(devices), show_security_hint=False)
    sys.stdout.flush()  # Keep the summary visible before capture/errors on stderr.
    failures = []
    for item in devices:
        address = item['device']
        print(f'\nDevice: {address}')
        try:
            info = inspect_device(address, protocol, unlock=False)
            if info.get('locked') is False:
                print_storage_info(address)
            else:
                print('Disk/partition metadata skipped: the device is locked or its security state is unknown.')
        except (OSError, ProtocolError, ValueError) as e:
            failures.append(address)
            print(f'Status unavailable for {address}: {e}', file=sys.stderr)
    if failures:
        raise ProtocolError(f'Status failed for {len(failures)} of {len(devices)} device(s). All candidates were processed.')


def unlock_all(protocol='auto'):
    """Attempt each supported physical USB drive once; preserve per-drive guards."""
    candidates, seen = [], set()
    for item in list_devices():
        try:
            # Batch mode never overrides unknown/excluded model identities.
            select_protocol(item, 'auto')
        except (ProtocolError, ValueError):
            continue
        address = item.get('usb_device') or item['device']
        if address not in seen:
            seen.add(address)
            candidates.append(item)
    if not candidates:
        raise ProtocolError('No supported Samsung T5/T7 USB devices found.')
    failures = []
    for item in candidates:
        device = item['device']
        print(f'\nDevice: {device}')
        try:
            inspect_device(device, protocol, unlock=True)
        except (OSError, ProtocolError, ValueError) as e:
            failures.append(device)
            print(f'Unlock failed or unconfirmed for {device}: {e}', file=sys.stderr)
    if failures:
        raise ProtocolError(f'Unlock failed or was unconfirmed for {len(failures)} of '
                            f'{len(candidates)} device(s). All candidates were processed.')


def usb_speed_label(speed):
    try:
        mbps = float(speed)
        if mbps > 0:
            return f'{mbps / 1000:g} Gb/s' if mbps >= 1000 else f'{mbps:g} Mb/s'
    except (ValueError, TypeError):
        pass
    return 'Unknown'


def mac_list_storage_info(identity, registry):
    """Use cached IOMedia properties; never wait for Disk Arbitration/diskutil."""
    target = mac_usb_node(registry, identity)
    def collect(node):
        children = []
        for child in node.get('IORegistryEntryChildren', []):
            children.extend(collect(child))
        name = node.get('BSD Name', '')
        if not re.fullmatch(r'disk\d+(?:s\d+)*', name):
            return children
        return [dict(name='/dev/' + name,
                     type='disk' if re.fullmatch(r'disk\d+', name) else 'partition',
                     size_bytes=node.get('Size'),
                     filesystem=node.get('FilesystemType') or 'unknown',
                     label=node.get('Volume Name') or node.get('VolumeName') or '',
                     children=children)]
    return {'disks': collect(target)}


def enrich_list_devices(devices):
    """Read OS metadata only; never open a SCSI transport or query security."""
    result = []
    registry = []
    registry_error = None
    if sys.platform == 'darwin' and devices:
        # One snapshot for every device, instead of serial diskutil requests.
        try:
            registry = plist_output(['/usr/sbin/ioreg', '-a', '-l', '-r', '-c', 'IOUSBHostDevice'])
            if not registry:
                registry = plist_output(['/usr/sbin/ioreg', '-a', '-l', '-r', '-c', 'IOUSBDevice'])
        except ProtocolError as e:
            registry_error = e
    for device in devices:
        item = dict(device)
        item.setdefault('connection', 'Unknown')
        item['disks'] = []
        try:
            if sys.platform == 'darwin':
                if registry_error is not None:
                    raise registry_error
                metadata = mac_list_storage_info(item, registry)
            else:
                metadata = linux_storage_info(item['device'], include_mounts=False)
            def clean(node):
                return {key: ([clean(child) for child in value] if key == 'children' else value)
                        for key, value in node.items() if key != 'mountpoints'}
            item['disks'] = [clean(disk) for disk in metadata['disks']]
        except (OSError, ProtocolError, ValueError) as e:
            item['metadata_error'] = str(e)
        result.append(item)
    return result


def print_device_list(devices, *, show_security_hint=True):
    """Number candidates without claiming a USB storage interface."""
    if not devices:
        print('No Samsung USB devices found.')
        return
    def safe(value):
        return json.dumps(str(value), ensure_ascii=False)[1:-1]
    rows = []
    for index, item in enumerate(devices, 1):
        base = [str(index), safe(item.get('serial') or 'Unknown'),
                safe(item.get('product') or 'Unknown'), safe(item['device']),
                safe(item.get('connection') or 'Unknown')]
        disks = item.get('disks', [])
        first = True
        for disk in disks:
            volumes = []
            def collect(node):
                if node.get('label') or node.get('filesystem') not in (None, '', 'unknown'):
                    volumes.append(node)
                for child in node.get('children', []):
                    collect(child)
            collect(disk)
            for volume in volumes or [None]:
                rows.append((base if first else [''] * len(base)) +
                            [safe(disk['name']), format_size(disk.get('size_bytes')),
                             safe((volume.get('label') or volume['name']) if volume else '-'),
                             safe(volume.get('filesystem') or 'Unknown') if volume else '-'])
                first = False
        if first:
            rows.append(base + ['Unknown' if item.get('metadata_error') else '-', '-', '-', '-'])
    headers = ['#', 'Serial', 'Model', 'Address', 'Connection', 'VisibleDisk', 'VisibleSize', 'Volume', 'Filesystem']
    widths = [max(len(row[column]) for row in [headers, *rows]) for column in range(len(headers))]
    for row in [headers, *rows]:
        print('  '.join(value.ljust(width) for value, width in zip(row, widths)).rstrip())
    for index, item in enumerate(devices, 1):
        if item.get('metadata_error'):
            print(f'  [{index}] Disk metadata unavailable: ' + safe(item['metadata_error']))
        if item.get('access_error') or item.get('permission_hint'):
            print(f'  [{index}] ' + safe(item.get('permission_hint') or item['access_error']))
    if show_security_hint:
        print('Password protection / lock state: Unknown (not queried by list). Use status --serial SERIAL.')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=('list', 'status', 'unlock'))
    target = p.add_mutually_exclusive_group()
    target.add_argument('--all', action='store_true', help='Unlock all supported Samsung USB drives sequentially; use PSSD_T7_PASSWORD for unattended operation')
    target.add_argument('--serial', help='Select a drive by its exact USB serial number (recommended; independent of USB address changes)')
    target.add_argument('--device', help='Linux: /dev/sgN or usb:bus:address; macOS: usb:bus:address; omit for all devices in status/list, or interactive selection in unlock')
    p.add_argument('--json', action='store_true', help='Output list as JSON (list only)')
    p.add_argument('--protocol', choices=('auto', 'legacy', 'tcg'), default='auto')
    a = p.parse_args()
    if a.json and a.action != 'list':
        p.error('--json is only valid with list')
    if a.all and a.action != 'unlock':
        p.error('--all is only valid with unlock; list/status already default to all devices')
    if a.action == 'list':
        devices = list_devices()
        if a.serial:
            devices = [item for item in devices if item.get('serial') == a.serial]
        if a.device:
            devices = [item for item in devices if item['device'] == a.device]
        devices = enrich_list_devices(devices)
        if a.json:
            print(json.dumps(devices, ensure_ascii=False, indent=2))
        else:
            print_device_list(devices)
        return
    if a.action == 'status':
        device = resolve_serial(a.serial) if a.serial else a.device
        show_status(device, a.protocol)
        return
    if a.all:
        unlock_all(a.protocol)
        return
    device = resolve_serial(a.serial) if a.serial else a.device if a.device else select_device(prefer_serial=True)
    inspect_device(device, a.protocol, unlock=True)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ProtocolError, ValueError) as e:
        print('Error: ' + str(e), file=sys.stderr)
        sys.exit(1)
    except (KeyboardInterrupt, EOFError):
        print('\nCancelled.', file=sys.stderr)
        sys.exit(130)

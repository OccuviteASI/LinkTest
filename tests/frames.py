"""Hand-built LLDP and CDP frames for the tests (run as a script on Linux to send them: frames.py <iface> [delay])."""
import struct
def tlv(t, v): return struct.pack("!H", (t << 9) | len(v)) + v
def lldp_frame(src=bytes.fromhex("0011223344aa")):
    body = (tlv(1, b"\x04" + bytes.fromhex("0011223344aa")) + tlv(2, b"\x05" + b"Gi1/0/17") + tlv(3, b"\x00\x78") +
            tlv(4, b"Office 214 wall port B") + tlv(5, b"sw-floor2-east") + tlv(6, b"Aruba 2930F-48G JL262A, WC.16.11") +
            tlv(7, b"\x00\x14\x00\x04") + tlv(8, b"\x05\x01" + bytes([10, 20, 0, 12]) + b"\x02\x00\x00\x00\x01\x00") +
            tlv(127, b"\x00\x80\xc2\x01" + struct.pack("!H", 120)) + tlv(127, b"\x00\x80\xc2\x03" + struct.pack("!H", 120) + b"\x05Staff") +
            tlv(127, b"\x00\x12\x0f\x04" + struct.pack("!H", 1522)) + tlv(0, b""))
    return bytes.fromhex("0180c200000e") + src + b"\x88\xcc" + body
def cdp_frame(src=bytes.fromhex("00aabbccdd01")):
    def t(ty, v): return struct.pack("!HH", ty, len(v) + 4) + v
    cdp = b"\x02\xb4\x00\x00" + t(1, b"core-sw1.example.com") + t(3, b"GigabitEthernet0/5") + t(4, struct.pack("!I", 0x28)) + \
        t(5, b"Cisco IOS Software, C2960 Software\nline2") + t(6, b"cisco WS-C2960-24TT-L") + t(0x0A, struct.pack("!H", 30)) + \
        t(0x16, struct.pack("!I", 1) + b"\x01\x01\xcc\x00\x04" + bytes([10, 0, 0, 2]))
    llc = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00" + cdp
    return bytes.fromhex("01000ccccccc") + src + struct.pack("!H", len(llc)) + llc
if __name__ == "__main__":
    import socket, sys, time
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind((sys.argv[1], 0))
    time.sleep(float(sys.argv[2]) if len(sys.argv) > 2 else 0)
    s.send(lldp_frame()); time.sleep(0.3); s.send(cdp_frame()); print("sent")

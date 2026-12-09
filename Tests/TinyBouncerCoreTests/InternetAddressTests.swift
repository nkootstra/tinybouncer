import Testing
import TinyBouncerCore

/// Each address in, its canonical spelling out (RFC 5952 for IPv6), or nil when it must be rejected.
@Test(
  arguments: [
    ("0.0.0.0", "0.0.0.0"),
    ("192.168.1.10", "192.168.1.10"),
    ("255.255.255.255", "255.255.255.255"),
    ("256.0.0.1", nil),
    ("1.2.3", nil),
    ("1.2.3.4.5", nil),
    ("1.2.3.", nil),
    ("01.2.3.4", nil),
    ("1.2.3.4 ", nil),
    ("1.2.-3.4", nil),
    ("::", "::"),
    ("::1", "::1"),
    ("2001:DB8:0:0:0:0:0:1", "2001:db8::1"),
    ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),
    ("2001:0db8:0000:0001:0000:0000:0000:0000", "2001:db8:0:1::"),
    ("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"),
    ("fe80::1:2", "fe80::1:2"),
    ("::ffff:192.0.2.1", "::ffff:192.0.2.1"),
    ("::ffff:c000:201", "::ffff:192.0.2.1"),
    ("64:ff9b::192.0.2.1", "64:ff9b::c000:201"),
    ("1:2:3:4:5:6:7:8:9", nil),
    ("1:2:3:4:5:6:7", nil),
    ("1::2::3", nil),
    ("1:::2", nil),
    ("12345::", nil),
    ("+1::", nil),
    ("g::", nil),
    ("fe80::1%en0", nil),
    ("::192.0.2.1:1", nil),
    ("", nil),
  ] as [(String, String?)])
func parsesAddresses(text: String, canonical: String?) {
  #expect(InternetAddress(text)?.description == canonical)
}

@Test(arguments: [
  ("10.0.0.0/8", "10.0.0.0", true),
  ("10.0.0.0/8", "10.255.255.255", true),
  ("10.0.0.0/8", "9.255.255.255", false),
  ("10.0.0.0/8", "11.0.0.0", false),
  ("192.168.1.0/24", "192.168.1.255", true),
  ("192.168.1.0/24", "192.168.2.0", false),
  ("192.168.1.77/24", "192.168.1.1", true),
  ("203.0.113.7/32", "203.0.113.7", true),
  ("203.0.113.7/32", "203.0.113.8", false),
  ("203.0.113.7", "203.0.113.7", true),
  ("0.0.0.0/0", "255.255.255.255", true),
  ("0.0.0.0/0", "::1", false),
  ("2001:db8::/32", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", true),
  ("2001:db8::/32", "2001:db9::", false),
  ("2001:db8::/33", "2001:db8:7fff::1", true),
  ("2001:db8::/33", "2001:db8:8000::", false),
  ("2001:db8::1/128", "2001:db8::1", true),
  ("2001:db8::1/128", "2001:db8::2", false),
  ("::/0", "2001:db8::1", true),
  ("::/0", "10.0.0.1", false),
])
func rangeContainsAddress(range: String, address: String, contains: Bool) throws {
  let range = try #require(IPRange(range))
  let address = try #require(InternetAddress(address))
  #expect(range.contains(address) == contains)
}

@Test(
  arguments: [
    ("192.168.1.77/24", "192.168.1.0/24"),
    ("203.0.113.7/32", "203.0.113.7"),
    ("2001:DB8::1/32", "2001:db8::/32"),
    ("0.0.0.0/0", "0.0.0.0/0"),
    ("10.0.0.0/33", nil),
    ("::/129", nil),
    ("10.0.0.0/", nil),
    ("10.0.0.0/+8", nil),
    ("10.0.0.0/-1", nil),
    ("/8", nil),
    ("10.0.0.0/8/8", nil),
  ] as [(String, String?)])
func parsesRanges(text: String, canonical: String?) {
  #expect(IPRange(text)?.description == canonical)
}

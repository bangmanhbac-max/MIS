"""
Unit test kiểm thử module lexical_features.
Thuộc nhiệm vụ T05 - Đề tài NCKH Phishing URL Detection.
Tác giả: Minh

Kiểm thử các nhóm:
1. Độ dài và bóc tách thành phần URL.
2. Tính toán Shannon Entropy.
3. Đếm tỷ lệ chữ số, ký tự đặc biệt, dấu chấm, dấu @.
4. Phát hiện địa chỉ IP, cổng port, độ sâu subdomain.
5. Phân tích ngữ âm (nguyên âm/phụ âm).
6. Nhận diện từ khóa lừa đảo nhạy cảm.
7. Xử lý trường hợp ngoại lệ (chuỗi rỗng, không có scheme).
8. Vector đặc trưng kết hợp (Lexical + Unicode).
"""

import sys
import os
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.features.lexical_features import (
    compute_shannon_entropy,
    parse_url_components,
    compute_subdomain_depth,
    is_ip_address,
    compute_vowel_consonant_ratio,
    compute_max_consecutive_consonants,
    extract_lexical_features,
    extract_combined_features,
)


class TestLexicalFeatures(unittest.TestCase):

    def test_shannon_entropy(self):
        # Chuỗi rỗng -> entropy = 0.0
        self.assertEqual(compute_shannon_entropy(""), 0.0)
        # Chuỗi đồng nhất một ký tự -> entropy = 0.0
        self.assertEqual(compute_shannon_entropy("aaaaaa"), 0.0)
        # Chuỗi đa dạng ký tự ngẫu nhiên -> entropy cao (> 2.5)
        ent = compute_shannon_entropy("abcdef123456!@#$%")
        self.assertGreater(ent, 3.5)

    def test_parse_components(self):
        # URL chuẩn có scheme
        scheme, domain, path, query = parse_url_components("https://secure.paypal.com:443/login?user=1")
        self.assertEqual(scheme, "https")
        self.assertEqual(domain, "secure.paypal.com")
        self.assertEqual(path, "/login")
        self.assertEqual(query, "user=1")

        # URL không có scheme
        scheme, domain, path, query = parse_url_components("google.com/search")
        self.assertEqual(domain, "google.com")
        self.assertEqual(path, "/search")

    def test_ip_address_detection(self):
        self.assertTrue(is_ip_address("192.168.1.1"))
        self.assertTrue(is_ip_address("8.8.8.8"))
        self.assertFalse(is_ip_address("google.com"))
        self.assertFalse(is_ip_address("192.168.1.999"))  # IP không hợp lệ

    def test_subdomain_depth(self):
        self.assertEqual(compute_subdomain_depth("google.com"), 1)
        self.assertEqual(compute_subdomain_depth("mail.google.com"), 2)
        self.assertEqual(compute_subdomain_depth("login.verify.account.paypal.com"), 4)

    def test_vowel_consonants(self):
        # 'banana' -> 3 vowels (a,a,a), 3 consonants (b,n,n) -> ratio = 1.0
        ratio = compute_vowel_consonant_ratio("banana")
        self.assertAlmostEqual(ratio, 1.0, places=2)

        # 'rhythm' -> 0 vowels, 6 consonants -> max consecutive = 6
        max_c = compute_max_consecutive_consonants("rhythm")
        self.assertEqual(max_c, 6)

    def test_suspicious_keywords(self):
        feats = extract_lexical_features("http://paypal.security-update.com/login/verify")
        # Chứa: paypal, update, security, login, verify -> ít nhất 4 từ khóa
        self.assertGreaterEqual(feats["suspicious_keyword_count"], 4)

    def test_special_symbols(self):
        # URL có dấu @ giả mạo cú pháp và cổng port
        url = "http://legit.com@phishing-server.com:8080/path//redirect"
        feats = extract_lexical_features(url)
        self.assertTrue(feats["has_at_symbol"])
        self.assertTrue(feats["has_port"])
        self.assertTrue(feats["has_double_slash_in_path"])

    def test_edge_cases_empty_and_none(self):
        empty_feats = extract_lexical_features("")
        self.assertEqual(empty_feats["url_length"], 0)
        self.assertEqual(empty_feats["char_entropy"], 0.0)

        none_feats = extract_lexical_features(None)
        self.assertEqual(none_feats["url_length"], 0)

        schemeless_slash = extract_lexical_features("github.com/")
        self.assertFalse(schemeless_slash["has_port"])
        schemeless_port = extract_lexical_features("github.com:8443/login")
        self.assertTrue(schemeless_port["has_port"])

    def test_combined_features(self):
        # URL tấn công Cyrillic đồng hình có mã Punycode
        url = "http://xn--gogle-pqa.com/login"
        feats = extract_combined_features(url)
        # Kiểm tra sự hiện diện của cả 2 họ đặc trưng
        self.assertIn("url_length", feats)
        self.assertIn("char_entropy", feats)
        self.assertIn("has_punycode", feats)
        self.assertTrue(feats["has_punycode"])


if __name__ == "__main__":
    unittest.main()

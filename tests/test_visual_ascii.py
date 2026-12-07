import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.features.unicode_features import UTS39_CONFUSABLE_MAP, compute_uts39_skeleton
from src.features.visual_ascii import (
    compute_optical_pixel_similarity,
    detect_protected_brand_spoof,
    extract_ascii_visual_features,
    is_verified_protected_domain
)


class TestThreeTierHomographDefense(unittest.TestCase):

    def test_global_uts39_and_nfkc(self):
        self.assertGreater(len(UTS39_CONFUSABLE_MAP), 6000)
        skel_bold, cnt_bold = compute_uts39_skeleton("https://\U0001D41A\U0001D429\U0001D429\U0001D425\U0001D41E.com")
        self.assertEqual(skel_bold, "https://apple.com")
        self.assertEqual(cnt_bold, 5)

        skel_cher, cnt_cher = compute_uts39_skeleton("https://\u13A0\u13B3\u13DF.com")
        self.assertEqual(skel_cher, "https://DWC.com")
        self.assertEqual(cnt_cher, 3)

    def test_intrinsic_ascii_visual_features(self):
        feats_leet = extract_ascii_visual_features("https://c0rkpr0tect.ru")
        self.assertEqual(feats_leet["ascii_leet_sandwiched"], 2.0)

        feats_upper = extract_ascii_visual_features("https://paypaI.com/login")
        self.assertEqual(feats_upper["ascii_upper_I_in_lower"], 1.0)

        feats_cloud = extract_ascii_visual_features("https://cloud.com/")
        self.assertLess(feats_cloud["ascii_multi_fold_nat_gain"], 0.0)

        feats_rn = extract_ascii_visual_features("https://rnicrosoft.com/")
        self.assertGreater(feats_rn["ascii_multi_fold_nat_gain"], 0.0)

    def test_protected_brand_and_opencv_optical_sim(self):
        res_safe = detect_protected_brand_spoof("https://isvnu.edu.vn/")
        self.assertFalse(res_safe["is_brand_spoof"])

        res_cloud = detect_protected_brand_spoof("https://cloud.com/")
        self.assertFalse(res_cloud["is_brand_spoof"])

        res_rn = detect_protected_brand_spoof("https://rnicrosoft.com/verify")
        self.assertTrue(res_rn["is_brand_spoof"])
        self.assertEqual(res_rn["spoofed_brand"], "microsoft.com")
        self.assertGreater(res_rn["optical_pixel_similarity"], 0.80)

        res_i = detect_protected_brand_spoof("https://paypaI.com/login")
        self.assertTrue(res_i["is_brand_spoof"])
        self.assertEqual(res_i["spoofed_brand"], "paypal.com")
        self.assertGreater(res_i["optical_pixel_similarity"], 0.80)

        sim_identical = compute_optical_pixel_similarity("google", "google")
        self.assertEqual(sim_identical, 1.0)

    def test_edit1_optical_typosquat_and_verified_brand(self):
        res_githuh = detect_protected_brand_spoof("https://githuh.com/")
        self.assertTrue(res_githuh["is_brand_spoof"])
        self.assertEqual(res_githuh["spoofed_brand"], "github.com")
        self.assertGreater(res_githuh["optical_pixel_similarity"], 0.80)

        self.assertEqual(is_verified_protected_domain("https://github.com/login"), "github.com")
        self.assertIsNone(is_verified_protected_domain("https://githuh.com/"))
        self.assertIsNone(is_verified_protected_domain("https://paypaI.com/login"))
        self.assertIsNone(is_verified_protected_domain("https://www.g\u043e\u043egle.com/signin"))

    def test_api_inference_debiased_and_explainable(self):
        import api_server
        r_news = api_server.inspect_url_with_uniguard("https://dantri.com.vn/giao-duc")
        self.assertEqual(r_news["verdict"], "SAFE")
        self.assertEqual(r_news["anomalies"], [])

        r_web2 = api_server.inspect_url_with_uniguard("https://web2go.com/")
        self.assertEqual(r_web2["verdict"], "SAFE")
        self.assertEqual(r_web2["anomalies"], [])

        r_leet = api_server.inspect_url_with_uniguard("https://c0rkpr0tect.ru/")
        self.assertEqual(r_leet["verdict"], "PHISHING")
        self.assertTrue(len(r_leet["anomalies"]) >= 1)

        r_phish = api_server.inspect_url_with_uniguard("https://update-bank-verify-2026.xyz/login.php")
        self.assertEqual(r_phish["verdict"], "PHISHING")
        self.assertTrue(any("AI [LightGBM]" in a for a in r_phish["anomalies"]))

        sim_cl = compute_optical_pixel_similarity("faroclirectairporttransfers", "farodirectairporttransfers")
        self.assertGreater(sim_cl, 0.90)

        res_cl = api_server.inspect_url_with_uniguard("https://faroclirectairporttransfers.com/")
        self.assertIn(res_cl["verdict"], ("SUSPICIOUS", "PHISHING"))
        self.assertTrue(len(res_cl["anomalies"]) >= 1)

        res_dup = detect_protected_brand_spoof("https://gooogle.com/")
        self.assertTrue(res_dup["is_brand_spoof"])
        self.assertEqual(res_dup["spoofed_brand"], "google.com")


if __name__ == "__main__":
    unittest.main()

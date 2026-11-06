"""
Unit tests validating SPDX 3.0 AI Model Profile (JSON-LD) generation.
"""

import unittest
from scanner.provenance.spdx3_generator import SPDX3Generator


class TestSPDX3Generator(unittest.TestCase):
    def setUp(self):
        self.generator = SPDX3Generator()

    def test_generate_spdx3_structure(self):
        doc = self.generator.generate_spdx3_document(
            model_name="llama-3-8b",
            sha256_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            license_concluded="Apache-2.0",
            task="text-generation",
            parameters_count="8B",
        )

        self.assertEqual(doc["@context"], "https://spdx.org/rdf/3.0.0/spdx-context.jsonld")
        self.assertIn("@graph", doc)
        self.assertEqual(len(doc["@graph"]), 2)

        # Check document metadata
        spdx_doc = doc["@graph"][0]
        self.assertEqual(spdx_doc["@type"], "SpdxDocument")
        self.assertEqual(spdx_doc["creationInfo"]["specVersion"], "3.0.0")

        # Check AI package
        ai_pkg = doc["@graph"][1]
        self.assertEqual(ai_pkg["@type"], "AI:AIPackage")
        self.assertEqual(ai_pkg["name"], "llama-3-8b")
        self.assertEqual(ai_pkg["verifiedUsing"][0]["hashValue"], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(ai_pkg["AI:hyperparameters"]["task"], "text-generation")


if __name__ == "__main__":
    unittest.main()

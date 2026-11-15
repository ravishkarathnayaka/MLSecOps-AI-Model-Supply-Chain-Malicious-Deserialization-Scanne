"""
Unit tests validating Istio EnvoyFilter and WasmPlugin generator.
"""

import unittest
from admission_gate.istio_wasm_plugin_generator import IstioWasmPluginGenerator


class TestIstioWasmPluginGenerator(unittest.TestCase):
    def test_wasm_plugin_manifest(self):
        manifest = IstioWasmPluginGenerator.generate_wasm_plugin_manifest(
            plugin_name="prompt-guard",
            namespace="istio-system",
            image_url="oci://registry.local/wasm:v1",
        )

        self.assertEqual(manifest["apiVersion"], "extensions.istio.io/v1alpha1")
        self.assertEqual(manifest["kind"], "WasmPlugin")
        self.assertEqual(manifest["metadata"]["name"], "prompt-guard")
        self.assertEqual(manifest["spec"]["phase"], "AUTHZ")
        self.assertTrue(manifest["spec"]["pluginConfig"]["block_prompt_injection"])

    def test_envoy_rate_limit_filter(self):
        filter_manifest = IstioWasmPluginGenerator.generate_envoy_rate_limit_filter(
            filter_name="vllm-limiter",
            max_rpm=60,
        )

        self.assertEqual(filter_manifest["apiVersion"], "networking.istio.io/v1alpha3")
        self.assertEqual(filter_manifest["kind"], "EnvoyFilter")
        patches = filter_manifest["spec"]["configPatches"]
        self.assertEqual(len(patches), 1)
        patch_val = patches[0]["patch"]["value"]
        self.assertEqual(patch_val["name"], "envoy.filters.http.local_ratelimit")


if __name__ == "__main__":
    unittest.main()

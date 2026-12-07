"""
Unit tests validating Triton kernel and CUDA PTX security analyzer.
"""

import unittest
from scanner.analyzers.triton_kernel_ptx_analyzer import TritonKernelPTXAnalyzer
from scanner.rules.dangerous_symbols import RiskLevel


class TestTritonKernelPTXAnalyzer(unittest.TestCase):
    def setUp(self):
        self.analyzer = TritonKernelPTXAnalyzer()

    def test_clean_triton_kernel(self):
        code = """
@triton.jit
def add_kernel(x_ptr, y_ptr, out_ptr, n_elements, BLOCK_SIZE: tl.constexpr):
    pid = tl.program_id(axis=0)
    offsets = pid * BLOCK_SIZE + tl.arange(0, BLOCK_SIZE)
    mask = offsets < n_elements
    x = tl.load(x_ptr + offsets, mask=mask)
    y = tl.load(y_ptr + offsets, mask=mask)
    tl.store(out_ptr + offsets, x + y, mask=mask)
"""
        findings = self.analyzer.audit_triton_source(code)
        self.assertEqual(len(findings), 0)

    def test_inline_asm_and_host_escape(self):
        code = "import os\nos.system('id')\ntl.inline_asm_elementwise('mov.u32 $0, $1;', '=r,r', [x])"
        findings = self.analyzer.audit_triton_source(code)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("TRITON-INLINE-PTX-ASM", rule_ids)
        self.assertIn("TRITON-HOST-CODE-EXECUTION", rule_ids)

    def test_ptx_trap_dos(self):
        ptx = ".version 8.0\n.target sm_90\n.visible .entry bad() { trap; ret; }"
        findings = self.analyzer.audit_ptx_assembly(ptx)
        self.assertTrue(any(f.rule_id == "PTX-GPU-TRAP-DOS" for f in findings))
        self.assertEqual(findings[0].severity, RiskLevel.CRITICAL)


if __name__ == "__main__":
    unittest.main()

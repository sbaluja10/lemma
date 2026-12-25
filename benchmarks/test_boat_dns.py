import unittest
from unittest.mock import patch

import boat_dns as bench


class BenchmarkTests(unittest.TestCase):
    def test_summary(self):
        rows = [dict(ms=i) for i in range(100, 0, -1)] + [dict(error='timeout')]
        self.assertEqual(bench.summarize(rows), dict(ok=100, excluded=1, p50=50, p95=95, p99=99))
        self.assertEqual(bench.summarize(rows[-1:]), dict(ok=0, excluded=1))

    def test_burst(self):
        self.assertEqual(len(set(bench.HOSTS)), 100)
        rows = bench.burst(['127.0.0.1'] * 5, 3)
        self.assertEqual(bench.summarize(rows)['ok'], 5)

    @patch('boat_dns.request')
    def test_pair(self, request):
        normal = dict(ip='192.0.2.1', status='200', ms=4)
        request.side_effect = [normal, dict(normal, ms=6)]
        self.assertEqual(bench.pair('example.com', False)['ms'], -2)
        request.assert_called_with('example.com', normal['ip'])
        for other in [dict(normal, ip='192.0.2.2'), dict(normal, status='503'), dict(error='timeout')]:
            request.side_effect = [normal, other]
            self.assertIn('error', bench.pair('example.com', False))

    @patch('boat_dns.lookup', return_value=dict(ip='192.0.2.1'))
    @patch('boat_dns.request')
    def test_pinned_first(self, request, lookup):
        pinned = dict(ip='192.0.2.1', status='200', ms=5)
        request.side_effect = [pinned, dict(pinned, ms=7)]
        self.assertEqual(bench.pair('example.com', True)['ms'], 2)
        self.assertEqual(request.call_args_list[0].args, ('example.com', pinned['ip']))


if __name__ == '__main__':
    unittest.main()

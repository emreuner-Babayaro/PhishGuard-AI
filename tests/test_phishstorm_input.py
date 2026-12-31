import tempfile
import unittest
from pathlib import Path
from zipfile import ZipFile
from phishguard.phishstorm_input import read_phishstorm

class TestPhishstormInput(unittest.TestCase):
    def test_parser_and_accounting(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'test.zip'
            header = 'domain,' + ','.join('f' + str(i) for i in range(12)) + ',label\n'
            middle = ',0' * 12
            rows = ['example.test/path' + middle + ',0.0',
                    '"other.test/path,x"' + middle + ',1.0',
                    'broken,1.0',
                    'invalid.test' + middle + ',unexpected',
                    'bad\x01.test' + middle + ',1.0']
            with ZipFile(p, 'w') as z:
                z.writestr('urlset.csv', (header + '\n'.join(rows) + '\n').encode('latin-1'))
            got, counts = read_phishstorm(p, verify=False)
            self.assertEqual(got, [('example.test/path', 0), ('other.test/path,x', 1)])
            self.assertEqual(counts['malformed_lines'], 1)
            self.assertEqual(counts['invalid_label_lines'], 1)
            self.assertEqual(counts['empty_or_control_url_lines'], 1)
            self.assertEqual(counts['valid_input_rows'], 2)
            self.assertEqual(counts['by_class']['0']['explicit_scheme'], 0)
            with self.assertRaises(ValueError):
                read_phishstorm(p)

    def test_missing_class(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'test.zip'
            header = 'domain,' + ','.join('f' + str(i) for i in range(12)) + ',label\n'
            with ZipFile(p, 'w') as z:
                z.writestr('urlset.csv', header + 'example.test' + ',0' * 12 + ',0.0\n')
            with self.assertRaises(ValueError):
                read_phishstorm(p, verify=False)

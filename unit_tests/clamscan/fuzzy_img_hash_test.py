# Copyright (C) 2020-2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""
Run clamscan tests.
"""

import os
import struct
import sys
import unittest
import zipfile
import zlib

sys.path.append('../unit_tests')
import testcase


class TC(testcase.TestCase):
    @classmethod
    def setUpClass(cls):
        super(TC, cls).setUpClass()

        # Testing with our logo png file.
        TC.testfiles = TC.path_source / 'logo.png'

    @classmethod
    def tearDownClass(cls):
        super(TC, cls).tearDownClass()

    def setUp(self):
        super(TC, self).setUp()

    def tearDown(self):
        super(TC, self).tearDown()
        self.verify_valgrind_log()

    #
    # First check with the good database in all-match mode.
    #

    def test_sigs_good_allmatch(self):
        self.step_name('Test with a good database in all-match mode.')

        (TC.path_tmp / 'good.ldb').write_text(
            "logo.png.good;Engine:150-255,Target:0;0;fuzzy_img#af2ad01ed42993c7#0\n"
            "logo.png.bad.with.second.subsig;Engine:150-255,Target:0;0&1;deadbeef;fuzzy_img#af2ad01ed42993c7#0\n"
            "logo.png.good.with.second.subsig;Engine:150-255,Target:0;0&1;49484452;fuzzy_img#af2ad01ed42993c7#0\n"
        )

        command = '{valgrind} {valgrind_args} {clamscan} -d {path_db} {testfiles} --allmatch'.format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
            path_db=TC.path_tmp / 'good.ldb',
            testfiles=TC.testfiles,
        )
        output = self.execute_command(command)

        assert output.ec == 1  # virus

        expected_stdout = [
            'logo.png.good.UNOFFICIAL FOUND',
            'logo.png.good.with.second.subsig.UNOFFICIAL FOUND',
        ]
        unexpected_stdout = [
            'logo.png.bad.with.second.subsig.UNOFFICIAL FOUND',
        ]
        self.verify_output(output.out, expected=expected_stdout)

        # Try again with image fuzzy hashing disabled to verify the flag will disable this feature (at least for PNG files)
        command = '{valgrind} {valgrind_args} {clamscan} -d {path_db} {testfiles} --allmatch --scan-image-fuzzy-hash=no'.format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
            path_db=TC.path_tmp / 'good.ldb',
            testfiles=TC.testfiles,
        )
        output = self.execute_command(command)

        assert output.ec == 0  # virus

        # Try again with image scanning disabled to verify that the flag disables this feature (at least for PNG files)
        command = '{valgrind} {valgrind_args} {clamscan} -d {path_db} {testfiles} --allmatch --scan-image=no'.format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
            path_db=TC.path_tmp / 'good.ldb',
            testfiles=TC.testfiles,
        )
        output = self.execute_command(command)

        assert output.ec == 0  # virus


    @unittest.skipUnless(os.getenv('ENABLE_ROSETTA_IMAGE_HASH') == 'ON',
                         'requires a build with Rosetta Squint enabled')
    def test_rosetta_and_legacy_are_independent(self):
        output = self.execute_command(
            f'{TC.valgrind} {TC.valgrind_args} {TC.sigtool} --rosetta-img {TC.testfiles}'
        )
        assert output.ec == 0, output.err
        # Golden hash from the standalone Rosetta Squint Python port.
        self.assertEqual(output.out.strip().rsplit(' ', 1)[-1], '97e1789e2529c3c6')
        rosetta_hash = 0x97e1789e2529c3c6
        near_hash = rosetta_hash ^ 3
        db = TC.path_tmp / 'rosetta.ldb'
        db.write_text(
            'legacy;Engine:150-255,Target:0;0;fuzzy_img#af2ad01ed42993c7#0\n'
            f'rosetta.exact;Engine:150-255,Target:0;0;fuzzy_img_rosetta_v1#{rosetta_hash:016x}#0\n'
            f'rosetta.near;Engine:150-255,Target:0;0&1;fuzzy_img_rosetta_v1#{near_hash:016x}#2;49484452\n'
            'rosetta.legacy.hash;Engine:150-255,Target:0;0;fuzzy_img_rosetta_v1#af2ad01ed42993c7#0\n'
            f'rosetta.too.far;Engine:150-255,Target:0;0;fuzzy_img_rosetta_v1#{near_hash:016x}#1\n'
        )

        for legacy, rosetta in [('yes', 'yes'), ('no', 'yes'), ('yes', 'no'), ('no', 'no')]:
            with self.subTest(legacy=legacy, rosetta=rosetta):
                output = self.execute_command(
                    f'{TC.valgrind} {TC.valgrind_args} {TC.clamscan} --allmatch -d {db} '
                    f'--scan-image-fuzzy-hash={legacy} --scan-rosetta-image-fuzzy-hash={rosetta} '
                    f'{TC.testfiles}'
                )
                assert output.ec == int('yes' in (legacy, rosetta)), output.err
                self.assertEqual('legacy.UNOFFICIAL FOUND' in output.out, legacy == 'yes')
                self.assertEqual('rosetta.exact.UNOFFICIAL FOUND' in output.out, rosetta == 'yes')
                self.assertEqual('rosetta.near.UNOFFICIAL FOUND' in output.out, rosetta == 'yes')
                self.assertNotIn('rosetta.too.far.UNOFFICIAL FOUND', output.out)
                self.assertNotIn('rosetta.legacy.hash.UNOFFICIAL FOUND', output.out)

        output = self.execute_command(
            f'{TC.valgrind} {TC.valgrind_args} {TC.clamscan} --allmatch -d {db} '
            f'--scan-image=no {TC.testfiles}'
        )
        assert output.ec == 0, output.err

    @unittest.skipUnless(os.getenv('ENABLE_ROSETTA_IMAGE_HASH') == 'ON',
                         'requires a build with Rosetta Squint enabled')
    def test_rosetta_memory_budget(self):
        db = TC.path_tmp / 'rosetta-budget.ldb'
        db.write_text('rosetta.logo;Engine:150-255,Target:0;0;r_phash#97e1789e2529c3c6\n')

        # The budget allows 7 bytes per pixel, so 1K is far below any real image
        # and the logo must be skipped instead of hashed.
        for budget, found in [('1K', False), ('192M', True), ('0', True)]:
            with self.subTest(budget=budget):
                output = self.execute_command(
                    f'{TC.valgrind} {TC.valgrind_args} {TC.clamscan} -d {db} '
                    f'--max-rosetta-image-memory={budget} {TC.testfiles}'
                )
                assert output.ec == int(found), output.out + output.err
                self.assertEqual('rosetta.logo.UNOFFICIAL FOUND' in output.out, found)

    @unittest.skipUnless(os.getenv('ENABLE_ROSETTA_IMAGE_HASH') == 'ON',
                         'requires a build with Rosetta Squint enabled')
    def test_rosetta_with_self_protection_database(self):
        (TC.path_tmp / 'rosetta.ldb').write_text(
            'rosetta.logo;Engine:150-255,Target:0;0;r_phash#97e1789e2529c3c6\n'
            'rosetta.pcre;Engine:150-255,Target:0;0&1;r_phash#97e1789e2529c3c6;0/PNG/\n'
        )
        absent = b'This control string is absent from the logo.'
        (TC.path_tmp / 'control.sdb').write_text(f'control.unrelated:0:*:{absent.hex()}\n')
        output = self.execute_command(
            f'{TC.valgrind} {TC.valgrind_args} {TC.clamscan} --allmatch -d {TC.path_tmp} {TC.testfiles}'
        )
        assert output.ec == 1, output.out + output.err
        self.assertIn('rosetta.logo.UNOFFICIAL FOUND', output.out)
        self.assertIn('rosetta.pcre.UNOFFICIAL FOUND', output.out)
        self.assertNotIn('control.unrelated.UNOFFICIAL FOUND', output.out)

        (TC.path_tmp / 'control.sdb').write_text('control.protection:0:12:49484452\n')
        output = self.execute_command(
            f'{TC.valgrind} {TC.valgrind_args} {TC.clamscan} --gen-json -d {TC.path_tmp} {TC.testfiles}'
        )
        assert output.ec == 1, output.out + output.err
        self.assertIn('control.protection.UNOFFICIAL FOUND', output.out)
        self.assertNotIn('RosettaImageFuzzyHash', output.out + output.err)

    @unittest.skipUnless(os.getenv('ENABLE_ROSETTA_IMAGE_HASH') == 'ON',
                         'requires a build with Rosetta Squint enabled')
    def test_rosetta_generic_match_is_not_repeated_in_other_target_pass(self):
        db = TC.path_tmp / 'binary-image.ldb'
        db.write_text(
            'rosetta.generic;Engine:150-255,Target:0;0=1;r_phash#97e1789e2529c3c6\n'
            'rosetta.other;Engine:150-255,Target:14;0=1;r_phash#97e1789e2529c3c6\n'
            'rosetta.absence;Engine:150-255,Target:0;0=0;r_phash#97e1789e2529c3c6\n'
            'rosetta.alternative;Engine:150-255,Target:0;0|1;r_phash#97e1789e2529c3c6;49484452\n'
        )
        output = self.execute_command(
            f'{TC.valgrind} {TC.valgrind_args} {TC.clamscan} --allmatch '
            f'--file-type-hint=BINARY_DATA -d {db} {TC.testfiles}'
        )
        assert output.ec == 1, output.out + output.err
        self.assertEqual(output.out.count('rosetta.generic.UNOFFICIAL FOUND'), 1)
        self.assertEqual(output.out.count('rosetta.other.UNOFFICIAL FOUND'), 1)
        self.assertNotIn('rosetta.absence.UNOFFICIAL FOUND', output.out)
        self.assertEqual(output.out.count('rosetta.alternative.UNOFFICIAL FOUND'), 1)

        output = self.execute_command(
            f'{TC.valgrind} {TC.valgrind_args} {TC.clamscan} --allmatch '
            f'--scan-rosetta-image-fuzzy-hash=no --file-type-hint=BINARY_DATA -d {db} {TC.testfiles}'
        )
        assert output.ec == 1, output.out + output.err
        self.assertNotIn('rosetta.generic.UNOFFICIAL FOUND', output.out)
        self.assertEqual(output.out.count('rosetta.alternative.UNOFFICIAL FOUND'), 1)

    @unittest.skipUnless(os.getenv('ENABLE_ROSETTA_IMAGE_HASH') == 'ON',
                         'requires a build with Rosetta Squint enabled')
    def test_rosetta_counts_a_large_archived_image_once(self):
        original = TC.testfiles.read_bytes()
        # An ancillary PNG chunk can span multiple scan buffers without changing
        # the decoded pixels. Keep the original IEND chunk last.
        payload = b'Comment\x00' + b' ' * (2 * 1024 * 1024)
        chunk = b'tEXt' + payload
        padded = original[:-12] + struct.pack('>I', len(payload)) + chunk
        padded += struct.pack('>I', zlib.crc32(chunk)) + original[-12:]
        archive = TC.path_tmp / 'chunked.zip'
        with zipfile.ZipFile(archive, 'w') as file:
            file.writestr('padded.png', padded)
        db = TC.path_tmp / 'count.ldb'
        db.write_text('rosetta.count;Engine:150-255,Target:0;0=1;fuzzy_img_rosetta_v1#97e1789e2529c3c6\n')

        output = self.execute_command(
            f'{TC.valgrind} {TC.valgrind_args} {TC.clamscan} --allmatch -d {db} {archive}'
        )
        assert output.ec == 1, output.err
        self.assertIn('rosetta.count.UNOFFICIAL FOUND', output.out)

    @unittest.skipUnless(os.getenv('ENABLE_ROSETTA_IMAGE_HASH') == 'ON',
                         'requires a build with Rosetta Squint enabled')
    def test_named_rosetta_keywords(self):
        goldens = {'r_phash': '97e1789e2529c3c6', 'r_dhash': '12f0e8d4cce87000',
                   'r_ahash': '003c3c7e7e3c0000', 'r_chash': 'd100000300000e'}
        db = TC.path_tmp / 'named-rosetta.ldb'
        signatures = []
        for algorithm, expected in goldens.items():
            signatures.append(f'named.{algorithm};Engine:150-255,Target:0;0=1;{algorithm}#{expected}#0')
            published = self.execute_command(
                f'{TC.valgrind} {TC.valgrind_args} {TC.sigtool} --rosetta-img '
                f'--rosetta-algorithm={algorithm[2:]} {TC.testfiles}'
            )
            assert published.ec == 0, published.err
            self.assertEqual(published.out.strip().rsplit(' ', 1)[-1], expected)
        signatures += [
            'named.wrong;Engine:150-255,Target:0;0;r_dhash#97e1789e2529c3c6#0',
            'named.near;Engine:150-255,Target:0;0;r_chash#d100000300000f#1',
            'named.narrow;Engine:150-255,Target:0;0;r_chash#d100000300000d#1',
            'named.alias;Engine:150-255,Target:0;0;fuzzy_img_rosetta_v1#97e1789e2529c3c6',
        ]
        db.write_text('\n'.join(signatures) + '\n')
        output = self.execute_command(f'{TC.valgrind} {TC.valgrind_args} '
                                      f'{TC.clamscan} --allmatch -d {db} {TC.testfiles}')
        assert output.ec == 1, output.err
        for algorithm in (*goldens, 'near', 'alias'):
            self.assertIn(f'named.{algorithm}.UNOFFICIAL FOUND', output.out)
        for algorithm in ('wrong', 'narrow'):
            self.assertNotIn(f'named.{algorithm}.UNOFFICIAL FOUND', output.out)

    @unittest.skipUnless(os.getenv('ENABLE_ROSETTA_IMAGE_HASH') == 'OFF',
                         'requires a build without Rosetta Squint')
    def test_rosetta_database_rejected_when_unavailable(self):
        db = TC.path_tmp / 'unsupported.ldb'
        db.write_text('rosetta.unsupported;Engine:150-255,Target:0;0;fuzzy_img_rosetta_v1#97e1789e2529c3c6\n')
        output = self.execute_command(
            f'{TC.valgrind} {TC.valgrind_args} {TC.clamscan} -d {db} {TC.testfiles}'
        )
        assert output.ec == 2, output.err
        self.assertIn('This build does not support Rosetta Squint image hashes', output.err)

    #
    # Next check with the bad signatures
    #

    def test_sigs_bad_hash(self):
        self.step_name('Test Invalid hash')

        # Invalid hash
        (TC.path_tmp / 'invalid-hash.ldb').write_text(
            "logo.png.bad;Engine:150-255,Target:0;0;fuzzy_img#abcdef#0\n"
        )
        command = '{valgrind} {valgrind_args} {clamscan} -d {path_db} {testfiles} --allmatch'.format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
            path_db=TC.path_tmp / 'invalid-hash.ldb',
            testfiles=TC.testfiles,
        )
        output = self.execute_command(command)

        assert output.ec == 2  # error

        expected_stderr = [
            'LibClamAV Error: Failed to load',
            'Invalid hash: ImageFuzzyHash hash must be 16 characters in length: abcdef',
        ]
        unexpected_stdout = [
            'logo.png.bad.UNOFFICIAL FOUND',
        ]
        self.verify_output(output.err, expected=expected_stderr)
        self.verify_output(output.out, unexpected=unexpected_stdout)

    def test_sigs_bad_hamming(self):
        self.step_name('Test Unsupported hamming distance')

        # Unsupported hamming distance
        (TC.path_tmp / 'invalid-ham.ldb').write_text(
            "logo.png.bad;Engine:150-255,Target:0;0;fuzzy_img#af2ad01ed42993c7#1\n"
        )
        command = '{valgrind} {valgrind_args} {clamscan} -d {path_db} {testfiles} --allmatch'.format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
            path_db=TC.path_tmp / 'invalid-ham.ldb',
            testfiles=TC.testfiles,
        )
        output = self.execute_command(command)

        assert output.ec == 2  # error

        expected_stderr = [
            'LibClamAV Error: Failed to load',
            'Invalid hamming distance: 1',
        ]
        unexpected_stdout = [
            'logo.png.bad.UNOFFICIAL FOUND',
        ]
        self.verify_output(output.err, expected=expected_stderr)
        self.verify_output(output.out, unexpected=unexpected_stdout)

    def test_sigs_bad_algorithm(self):
        self.step_name('Test invalid fuzzy image hash algorithm')

        # invalid algorithm
        (TC.path_tmp / 'invalid-alg.ldb').write_text(
            "logo.png.bad;Engine:150-255,Target:0;0;fuzzy_imgy#af2ad01ed42993c7#0\n"
        )
        command = '{valgrind} {valgrind_args} {clamscan} -d {path_db} {testfiles} --allmatch'.format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
            path_db=TC.path_tmp / 'invalid-alg.ldb',
            testfiles=TC.testfiles,
        )
        output = self.execute_command(command)

        assert output.ec == 2  # error

        expected_stderr = [
            'cli_loadldb: failed to parse subsignature 0 in logo.png',
        ]
        unexpected_stdout = [
            'logo.png.bad.UNOFFICIAL FOUND',
        ]
        self.verify_output(output.err, expected=expected_stderr)
        self.verify_output(output.out, unexpected=unexpected_stdout)

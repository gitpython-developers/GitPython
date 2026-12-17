# Copyright (C) 2010, 2011 Sebastian Thiel (byronimo@gmail.com) and contributors
#
# This module is part of GitDB and is released under
# the New BSD License: https://opensource.org/license/bsd-3-clause/
"""Test everything about packs reading and writing"""
from gitdb.test.lib import (
    TestBase,
    with_rw_directory,
    fixture_path
)

from gitdb.stream import DeltaApplyReader

from gitdb.pack import (
    PackEntity,
    PackIndexFile,
    PackFile
)

from gitdb.base import (
    OInfo,
    OStream,
)

from gitdb.fun import delta_types
from gitdb.exc import ParseError, UnsupportedOperation
from gitdb.util import to_bin_sha

import hashlib
import pytest
import struct
import zlib

import os
import tempfile


#{ Utilities
def bin_sha_from_filename(filename):
    return to_bin_sha(os.path.splitext(os.path.basename(filename))[0][5:])


def _pack_object_header(type_id, size):
    first = (type_id << 4) | (size & 0x0f)
    size >>= 4
    out = bytearray()
    while size:
        out.append(first | 0x80)
        first = size & 0x7f
        size >>= 7
    out.append(first)
    return bytes(out)


def _encode_ofs_delta_offset(offset):
    out = bytearray([offset & 0x7f])
    offset >>= 7
    while offset:
        offset -= 1
        out.append(0x80 | (offset & 0x7f))
        offset >>= 7
    return bytes(reversed(out))


def _write_pack_and_index(rw_dir, name, objects):
    """Write a version 2 pack and index from (sha, packed_object_data) pairs."""
    pack_data = bytearray(struct.pack('>4sLL', b'PACK', 2, len(objects)))
    entries = list()
    for sha, packed_object in objects:
        offset = len(pack_data)
        pack_data += packed_object
        entries.append((sha, offset, len(packed_object)))
    pack_checksum = hashlib.sha1(pack_data).digest()
    pack_data += pack_checksum

    entries.sort(key=lambda entry: entry[0])
    fanout = b''.join(
        struct.pack('>L', sum(1 for sha, _, _ in entries if sha[0] <= i))
        for i in range(256)
    )
    index_data = bytearray(b'\xfftOc' + struct.pack('>L', 2) + fanout)
    for sha, _, _ in entries:
        index_data += sha
    for _, offset, size in entries:
        index_data += struct.pack('>L', zlib.crc32(pack_data[offset:offset + size]) & 0xffffffff)
    for _, offset, _ in entries:
        index_data += struct.pack('>L', offset)
    index_data += pack_checksum
    index_data += hashlib.sha1(index_data).digest()

    pack_path = os.path.join(rw_dir, name + '.pack')
    index_path = os.path.join(rw_dir, name + '.idx')
    with open(pack_path, 'wb') as fp:
        fp.write(pack_data)
    with open(index_path, 'wb') as fp:
        fp.write(index_data)
    return pack_path, index_path
#} END utilities


class TestPack(TestBase):

    packindexfile_v1 = (fixture_path('packs/pack-c0438c19fb16422b6bbcce24387b3264416d485b.idx'), 1, 67)
    packindexfile_v2 = (fixture_path('packs/pack-11fdfa9e156ab73caae3b6da867192221f2089c2.idx'), 2, 30)
    packindexfile_v2_3_ascii = (fixture_path('packs/pack-a2bf8e71d8c18879e499335762dd95119d93d9f1.idx'), 2, 42)
    packfile_v2_1 = (fixture_path('packs/pack-c0438c19fb16422b6bbcce24387b3264416d485b.pack'), 2, packindexfile_v1[2])
    packfile_v2_2 = (fixture_path('packs/pack-11fdfa9e156ab73caae3b6da867192221f2089c2.pack'), 2, packindexfile_v2[2])
    packfile_v2_3_ascii = (
        fixture_path('packs/pack-a2bf8e71d8c18879e499335762dd95119d93d9f1.pack'), 2, packindexfile_v2_3_ascii[2])

    def _assert_index_file(self, index, version, size):
        assert index.packfile_checksum() != index.indexfile_checksum()
        assert len(index.packfile_checksum()) == 20
        assert len(index.indexfile_checksum()) == 20
        assert index.version() == version
        assert index.size() == size
        assert len(index.offsets()) == size

        # get all data of all objects
        for oidx in range(index.size()):
            sha = index.sha(oidx)
            assert oidx == index.sha_to_index(sha)

            entry = index.entry(oidx)
            assert len(entry) == 3

            assert entry[0] == index.offset(oidx)
            assert entry[1] == sha
            assert entry[2] == index.crc(oidx)

            # verify partial sha
            for l in (4, 8, 11, 17, 20):
                assert index.partial_sha_to_index(sha[:l], l * 2) == oidx

        # END for each object index in indexfile
        self.assertRaises(ValueError, index.partial_sha_to_index, "\0", 2)

    def _assert_pack_file(self, pack, version, size):
        assert pack.version() == 2
        assert pack.size() == size
        assert len(pack.checksum()) == 20

        num_obj = 0
        for obj in pack.stream_iter():
            num_obj += 1
            info = pack.info(obj.pack_offset)
            stream = pack.stream(obj.pack_offset)

            assert info.pack_offset == stream.pack_offset
            assert info.type_id == stream.type_id
            assert hasattr(stream, 'read')

            # it should be possible to read from both streams
            assert obj.read() == stream.read()

            streams = pack.collect_streams(obj.pack_offset)
            assert streams

            # read the stream
            try:
                dstream = DeltaApplyReader.new(streams)
            except ValueError:
                # ignore these, old git versions use only ref deltas,
                # which we haven't resolved ( as we are without an index )
                # Also ignore non-delta streams
                continue
            # END get deltastream

            # read all
            data = dstream.read()
            assert len(data) == dstream.size

            # test seek
            dstream.seek(0)
            assert dstream.read() == data

            # read chunks
            # NOTE: the current implementation is safe, it basically transfers
            # all calls to the underlying memory map

        # END for each object
        assert num_obj == size

    def test_pack_index(self):
        # check version 1 and 2
        for indexfile, version, size in (self.packindexfile_v1, self.packindexfile_v2):
            index = PackIndexFile(indexfile)
            self._assert_index_file(index, version, size)
        # END run tests

    def test_pack(self):
        # there is this special version 3, but apparently its like 2 ...
        for packfile, version, size in (self.packfile_v2_3_ascii, self.packfile_v2_1, self.packfile_v2_2):
            pack = PackFile(packfile)
            self._assert_pack_file(pack, version, size)
        # END for each pack to test

    @with_rw_directory
    def test_pack_entity(self, rw_dir):
        pack_objs = list()
        for packinfo, indexinfo in ((self.packfile_v2_1, self.packindexfile_v1),
                                    (self.packfile_v2_2, self.packindexfile_v2),
                                    (self.packfile_v2_3_ascii, self.packindexfile_v2_3_ascii)):
            packfile, version, size = packinfo
            indexfile, version, size = indexinfo
            entity = PackEntity(packfile)
            assert entity.pack().path() == packfile
            assert entity.index().path() == indexfile
            pack_objs.extend(entity.stream_iter())

            count = 0
            for info, stream in zip(entity.info_iter(), entity.stream_iter()):
                count += 1
                assert info.binsha == stream.binsha
                assert len(info.binsha) == 20
                assert info.type_id == stream.type_id
                assert info.size == stream.size

                # we return fully resolved items, which is implied by the sha centric access
                assert not info.type_id in delta_types

                # try all calls
                assert len(entity.collect_streams(info.binsha))
                oinfo = entity.info(info.binsha)
                assert isinstance(oinfo, OInfo)
                assert oinfo.binsha is not None
                ostream = entity.stream(info.binsha)
                assert isinstance(ostream, OStream)
                assert ostream.binsha is not None

                # verify the stream
                try:
                    assert entity.is_valid_stream(info.binsha, use_crc=True)
                except UnsupportedOperation:
                    pass
                # END ignore version issues
                assert entity.is_valid_stream(info.binsha, use_crc=False)
            # END for each info, stream tuple
            assert count == size

        # END for each entity

        # pack writing - write all packs into one
        # index path can be None
        pack_path1 = tempfile.mktemp('', "pack1", rw_dir)
        pack_path2 = tempfile.mktemp('', "pack2", rw_dir)
        index_path = tempfile.mktemp('', 'index', rw_dir)
        iteration = 0

        def rewind_streams():
            for obj in pack_objs:
                obj.stream.seek(0)
        # END utility
        for ppath, ipath, num_obj in zip((pack_path1, pack_path2),
                                         (index_path, None),
                                         (len(pack_objs), None)):
            iwrite = None
            if ipath:
                ifile = open(ipath, 'wb')
                iwrite = ifile.write
            # END handle ip

            # make sure we rewind the streams ... we work on the same objects over and over again
            if iteration > 0:
                rewind_streams()
            # END rewind streams
            iteration += 1

            with open(ppath, 'wb') as pfile:
                pack_sha, index_sha = PackEntity.write_pack(pack_objs, pfile.write, iwrite, object_count=num_obj)
            assert os.path.getsize(ppath) > 100

            # verify pack
            pf = PackFile(ppath)
            assert pf.size() == len(pack_objs)
            assert pf.version() == PackFile.pack_version_default
            assert pf.checksum() == pack_sha
            pf.close()

            # verify index
            if ipath is not None:
                ifile.close()
                assert os.path.getsize(ipath) > 100
                idx = PackIndexFile(ipath)
                assert idx.version() == PackIndexFile.index_version_default
                assert idx.packfile_checksum() == pack_sha
                assert idx.indexfile_checksum() == index_sha
                assert idx.size() == len(pack_objs)
                idx.close()
            # END verify files exist
        # END for each packpath, indexpath pair

        # verify the packs thoroughly
        rewind_streams()
        entity = PackEntity.create(pack_objs, rw_dir)
        count = 0
        for info in entity.info_iter():
            count += 1
            for use_crc in range(2):
                assert entity.is_valid_stream(info.binsha, use_crc)
            # END for each crc mode
        # END for each info
        assert count == len(pack_objs)
        entity.close()

    def test_pack_64(self):
        # TODO: hex-edit a pack helping us to verify that we can handle 64 byte offsets
        # of course without really needing such a huge pack
        pytest.skip('not implemented')

    @with_rw_directory
    def test_pack_rejects_cyclic_and_invalid_delta_offsets(self, rw_dir):
        sha = b'\x00' * 20
        cases = (
            ('ofs_self_reference', b'\x60\x00', sha),
            ('ofs_underflow', b'\x60\x64', sha),
            ('ref_self_reference', b'\x70' + sha, sha),
        )
        for name, object_data, entry_sha in cases:
            pack_path, _ = _write_pack_and_index(
                rw_dir, name, [(entry_sha, object_data + zlib.compress(b''))])

            pack = PackFile(pack_path)
            entity = PackEntity(pack_path)
            try:
                if not name.startswith('ref_'):
                    self.assertRaises(ParseError, pack.collect_streams, 12)
                self.assertRaises(ParseError, entity.collect_streams_at_offset, 12)
                self.assertRaises(ParseError, entity.info, entry_sha)
            finally:
                pack.close()
                entity.close()

    @with_rw_directory
    def test_pack_resolves_ref_delta_to_ofs_delta(self, rw_dir):
        base = b'hello'
        base_sha = hashlib.sha1(b'blob %d\0' % len(base) + base).digest()
        base_packed = _pack_object_header(3, len(base)) + zlib.compress(base)

        ofs_offset = 12 + len(base_packed)
        ofs_delta = b'\x05\x0b\x0bhello world'
        ofs_packed = (
            _pack_object_header(6, len(ofs_delta)) +
            _encode_ofs_delta_offset(ofs_offset - 12) +
            zlib.compress(ofs_delta)
        )
        ofs_sha = hashlib.sha1(b'blob 11\0hello world').digest()

        ref_delta = b'\x0b\x11\x90\x0b\x06 brave'
        ref_packed = (
            _pack_object_header(7, len(ref_delta)) +
            ofs_sha +
            zlib.compress(ref_delta)
        )
        result = b'hello world brave'
        result_sha = hashlib.sha1(b'blob %d\0' % len(result) + result).digest()

        pack_path, _ = _write_pack_and_index(rw_dir, 'ref_to_ofs', [
            (base_sha, base_packed),
            (ofs_sha, ofs_packed),
            (result_sha, ref_packed),
        ])
        entity = PackEntity(pack_path)
        try:
            assert entity.stream(result_sha).read() == result
            assert entity.is_valid_stream(result_sha, use_crc=False)
        finally:
            entity.close()

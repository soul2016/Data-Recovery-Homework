"""
dftoolkit — an educational digital forensics toolkit.

Functional coverage is derived from the course content (digital forensics):
  1. fsanalysis    : volume/system analysis — MBR, GPT, FAT32, NTFS $MFT,
                     deleted-file recovery, timestomping detection, keyword
                     and hash-set (NSRL-style) search.
  2. carving       : header/footer signature carving and bi-fragmentation
                     gap carving (BGC) with multi-level object validation.
  3. orphanjpeg    : decoding of orphaned JPEG fragments via Huffman
                     self-synchronisation and invalid-codeword detection.
  4. imgforensics  : image forgery detection — copy-move forgery detection
                     (block matching), JPEG/EXIF header authentication and
                     error level analysis (ELA).
"""

__version__ = "1.0.0"

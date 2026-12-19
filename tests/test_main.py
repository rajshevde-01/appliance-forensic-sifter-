import pytest
from src.core import LogProcessor

def test_zyxel_detection():
    sigs = [{
        'id': 'CVE-2020-29583',
        'name': 'Zyxel',
        'pattern': '(?i)user\\s+zyfuser',
        'description': 'test'
    }]
    processor = LogProcessor(sigs)
    line = "Jan 10 10:00:00 auth-log: sshd[123]: Failed password for invalid user zyfuser from 1.2.3.4"
    result = processor.check_line(line)
    assert result is not None
    assert result['id'] == 'CVE-2020-29583'

def test_zoho_detection():
    sigs = [{
        'id': 'CVE-2019-8394',
        'name': 'Zoho',
        'pattern': 'POST.*(/servlet/UploadServlet)',
        'description': 'test'
    }]
    processor = LogProcessor(sigs)
    line = '127.0.0.1 - - [10/Jan/2024:12:00:00 +0000] "POST /servlet/UploadServlet HTTP/1.1" 200 456'
    result = processor.check_line(line)
    assert result is not None
    assert result['id'] == 'CVE-2019-8394'
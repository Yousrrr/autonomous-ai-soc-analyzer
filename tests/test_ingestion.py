from src.ingestion import parse_line


def test_failed_password():
    line = "Dec 10 07:13:43 LabSZ sshd[24227]: Failed password for root from 5.36.59.76 port 42393 ssh2"
    entry = parse_line(line)
    assert entry is not None
    assert entry.event_type == "SSH_LOGIN_FAILED"
    assert entry.ip_source == "5.36.59.76"
    assert entry.user == "root"


def test_accepted_password():
    line = "Dec 10 09:32:20 LabSZ sshd[24680]: Accepted password for fztu from 119.137.62.142 port 49116 ssh2"
    entry = parse_line(line)
    assert entry is not None
    assert entry.event_type == "SSH_LOGIN_SUCCESS"
    assert entry.ip_source == "119.137.62.142"


def test_invalid_user():
    line = "Dec 10 07:11:42 LabSZ sshd[24224]: Invalid user chen from 202.100.179.208"
    entry = parse_line(line)
    assert entry is not None
    assert entry.event_type == "SSH_INVALID_USER"
    assert entry.ip_source == "202.100.179.208"


def test_unmatched_line_returns_none():
    line = "Dec 10 07:13:43 LabSZ sshd[24227]: input_userauth_request: invalid user root [preauth]"
    assert parse_line(line) is None
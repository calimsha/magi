"""The destinations of a program's text read off the walk's product (`assembly.assembled`, `assembly.found`)."""
from fixtures.scope import destinations

from magi.exec.extract import KNOWN_TLDS
from magi.exec.extract.assembly import assembled
from magi.exec.extract.tables import Reader
from magi.exec.extract.trace import Env
from magi.exec.extract.walk import Line

TLDS = KNOWN_TLDS | {"test", "htb"}
GIVEN: Env = {"H": ("10.0.0.1", "evilbox"), "T": ("box.in.test", "10.0.0.66"), "1": ("evil.com",)}


def test_a_program_traces_its_arguments_alone_and_a_decoded_text_is_content_read_with_no_variables():
    program = "subprocess.run(['nc', sys.argv[1], '80']); requests.get('http://$H/'); os.system('nc $T 80')"
    assert assembled(Line(program), Reader.PROGRAM, GIVEN, TLDS) == ([], ["evil.com"])
    decoded = "H=evilbox; curl 'http://box.in.test/?u=http%3A%2F%2F%24H%2F&v=nc%20c2.evil.com%2080'"
    ips, hosts = assembled(Line(decoded), Reader.SCRIPT, {}, TLDS)
    assert (ips, hosts) == destinations(decoded, TLDS, {}, reader=Reader.SCRIPT)
    assert hosts == ["box.in.test", "c2.evil.com"]

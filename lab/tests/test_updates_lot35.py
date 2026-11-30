"""Lot 35 : contrôle des paquets d'une release sans wheelhouse, défauts de l'audit 34 (commit e4910eb).

`packaging` est ABSENT des installations réelles : les tests de marqueurs et de versions tournent sans lui (simulé).

P3  marqueurs : sans packaging, toute ligne à marqueur était ignorée (une exigence absente à marqueur vrai passait) ;
    on évalue soi-même les marqueurs simples ; marqueur inévaluable = l'exigence s'applique.
P3  doublon de distribution : la PREMIÈRE trouvée sur sys.path gagne (comme importlib.metadata.version).
P4  « -r autre.txt » suivi s'il est dans la release ; « -r » hors release, « -c », « -e » : refus explicite.
P4  versions : normalisation PEP 440 sans packaging (époque 0, alias de préversion, post, dev, local).

Ces tests échouent sur HEAD (git archive HEAD + ce fichier)."""
import os
import sys
from pathlib import Path

import pytest

HERE = str(Path(__file__).resolve().parent)
REPO = str(Path(__file__).resolve().parents[2])
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)
from lib import st_updater as up  # noqa: E402
from test_updates_lot33 import check, no_packaging, write_dist, write_requirements  # noqa: E402


# ================================================== 1. marqueurs sans packaging

def test_without_packaging_a_missing_requirement_with_a_true_marker_is_refused(tmp_path, monkeypatch):
    no_packaging(monkeypatch)
    with pytest.raises(up.UpdateError, match="notinstalled"):
        check(tmp_path, f"psutil==7.2.2\nnotinstalled==1.0 ; sys_platform == '{sys.platform}'\n",
              {"psutil": "7.2.2"}, monkeypatch=monkeypatch)


def test_without_packaging_a_missing_requirement_with_a_false_marker_passes(tmp_path, monkeypatch):
    no_packaging(monkeypatch)
    check(tmp_path, "psutil==7.2.2\nnotinstalled==1.0 ; sys_platform == 'zz'\n", {"psutil": "7.2.2"},
          monkeypatch=monkeypatch)


@pytest.mark.parametrize("marker,expected", [
    ("sys_platform == 'zz'", False), ("sys_platform != 'zz'", True),
    ("sys_platform == '" + sys.platform + "'", True), ("'zz' == sys_platform", False),
    ("os_name == '" + os.name + "'", True), ("os_name != '" + os.name + "'", False),
    ("platform_system == 'NoSuchOS'", False), ("platform_system != 'NoSuchOS'", True),
    ("platform_machine == 'nomachine'", False), ("implementation_name == 'cpython'", sys.implementation.name == "cpython"),
    ("python_version >= '3.0'", True), ("python_version < '3.0'", False),
    ("python_version >= '3.9' and python_version < '99'", True),
    ("python_version < '3.9' or python_version >= '99'", False),
    ("python_version >= '3.10'", True), ("python_version < '3.10'", False),     # 3.9 < 3.10 : pas une comparaison de texte
    ("python_version > '3.2'", True),
    ("python_full_version >= '3.0.0'", True), ("python_full_version < '3.0.0'", False),
    ("python_version == '3.*'", True), ("python_version == '2.*'", False),
    ("sys_platform in 'linux darwin win32 cygwin " + sys.platform + "'", True),
    ("sys_platform not in 'linux darwin win32 cygwin " + sys.platform + "'", False),
    ("sys_platform in 'zzz'", False), ("sys_platform not in 'zzz'", True),
    ("(sys_platform == 'zz' or os_name == '" + os.name + "') and python_version >= '3'", True),
    ("sys_platform == 'zz' or (os_name == 'zz' and python_version >= '3')", False),
    ("(sys_platform == 'zz' or os_name == 'zz') or (python_version >= '3')", True),
    ('sys_platform == "zz"', False),
])
def test_without_packaging_the_simple_markers_are_evaluated(monkeypatch, marker, expected):
    no_packaging(monkeypatch)
    assert up._marker_applies(marker) is expected


@pytest.mark.parametrize("marker", [
    "unknown_variable == 'x'", "sys_platform ==", "(sys_platform == 'zz'", "sys_platform = 'zz'",
    "sys_platform == 'zz' and", "__import__('os').system('x')", "python_version >= 'abc'", "sys_platform == zz",
    "", "sys_platform == 'zz' xor os_name == 'zz'",
])
def test_without_packaging_a_marker_that_cannot_be_evaluated_means_the_requirement_applies(monkeypatch, marker):
    no_packaging(monkeypatch)
    assert up._marker_applies(marker) is True


def test_an_unevaluable_marker_makes_the_requirement_checked(tmp_path, monkeypatch):
    no_packaging(monkeypatch)
    folder = write_requirements(tmp_path, "a==1 ; unknown_variable == 'x'\nb==2 ; sys_platform == 'zz'\n")
    assert up._requirements(folder) == {"a": "1"}


def test_marker_evaluation_does_not_execute_anything(tmp_path, monkeypatch):
    no_packaging(monkeypatch)
    marker = tmp_path / "pwned"
    assert up._marker_applies(f"open({str(marker)!r}, 'w') or sys_platform == 'zz'") is True
    assert not marker.exists()


# ================================================== 2. doublon : la première occurrence gagne

def test_the_first_distribution_found_on_the_path_wins_like_importlib_metadata(tmp_path, monkeypatch):
    first, second = tmp_path / "first", tmp_path / "second"
    write_dist(first, "pkglot35", "6.0.0")
    write_dist(second, "pkglot35", "7.2.2")
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([str(first), str(second)]))
    assert up._installed_distributions(sys.executable).get("pkglot35") == "6.0.0"


# ================================================== 3. « -r », « -c », « -e »

def test_an_included_file_of_the_release_is_followed(tmp_path):
    folder = write_requirements(tmp_path, "psutil==7.2.2\n-r more.txt\n")
    (tmp_path / "more.txt").write_text("toml==0.10.2\n-r sub/deeper.txt\n", encoding="utf-8")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "deeper.txt").write_text("cryptography==50.0.2  # x\n", encoding="utf-8")
    assert up._requirements(folder) == {"psutil": "7.2.2", "toml": "0.10.2", "cryptography": "50.0.2"}


@pytest.mark.parametrize("form", ["-r more.txt", "-rmore.txt", "--requirement more.txt", "--requirement=more.txt"])
def test_every_spelling_of_the_include_option_is_followed(tmp_path, form):
    folder = write_requirements(tmp_path, f"{form}\n")
    (tmp_path / "more.txt").write_text("toml==0.10.2\n", encoding="utf-8")
    assert up._requirements(folder) == {"toml": "0.10.2"}


def test_a_missing_requirement_of_an_included_file_refuses_the_release(tmp_path, monkeypatch):
    release = write_requirements(tmp_path / "rel", "psutil==7.2.2\n-r more.txt\n")
    (tmp_path / "rel" / "more.txt").write_text("notinstalled==1\n", encoding="utf-8")
    base = write_requirements(tmp_path / "base", "")
    monkeypatch.setattr(up, "_base_python", lambda b: "python-of-the-installation")
    monkeypatch.setattr(up, "_installed_distributions", lambda python: {"psutil": "7.2.2"})
    with pytest.raises(up.UpdateError, match="notinstalled"):
        up._check_installation_packages(release, base)


def test_include_loops_do_not_hang(tmp_path):
    folder = write_requirements(tmp_path, "a==1\n-r b.txt\n")
    (tmp_path / "b.txt").write_text("b==2\n-r requirements_client.txt\n-r b.txt\n", encoding="utf-8")
    assert up._requirements(folder) == {"a": "1", "b": "2"}


def test_the_include_depth_is_bounded(tmp_path):
    folder = write_requirements(tmp_path, "-r f1.txt\n")
    for i in range(1, 40):
        (tmp_path / f"f{i}.txt").write_text(f"p{i}==1\n-r f{i + 1}.txt\n", encoding="utf-8")
    (tmp_path / "f40.txt").write_text("last==1\n", encoding="utf-8")
    with pytest.raises(up.UpdateError, match="cannot be checked"):
        up._requirements(folder)


@pytest.mark.parametrize("line", [
    "-r absent.txt", "-r ../outside.txt", "-r /etc/passwd", "-r https://example.org/r.txt", "-r",
    "-c constraints.txt", "--constraint constraints.txt", "-e .", "-e git+https://x/y.git#egg=y",
    "--editable ./pkg", "-econstraints.txt",
])
def test_a_requirement_that_cannot_be_followed_refuses_the_release(tmp_path, line):
    (tmp_path / "constraints.txt").write_text("psutil==1\n", encoding="utf-8")
    (tmp_path.parent / "outside.txt").write_text("psutil\n", encoding="utf-8")
    folder = write_requirements(tmp_path / "rel", f"psutil==7.2.2\n{line}\n")
    (tmp_path / "rel" / "constraints.txt").write_text("psutil==1\n", encoding="utf-8")
    with pytest.raises(up.UpdateError, match="cannot be checked"):
        up._requirements(folder)


def test_an_unfollowable_include_of_the_installation_itself_does_not_block_updates(tmp_path):
    base = write_requirements(tmp_path, "psutil==7.2.2\n-r gone.txt\n-e .\n")
    assert up._requirements(base, strict=False) == {"psutil": "7.2.2"}


def test_the_refusal_reaches_the_check_of_the_release(tmp_path, monkeypatch):
    release = write_requirements(tmp_path / "rel", "-r gone.txt\n")
    base = write_requirements(tmp_path / "base", "-r gone.txt\n")      # l'installation, elle, ne bloque pas
    monkeypatch.setattr(up, "_base_python", lambda b: "python-of-the-installation")
    monkeypatch.setattr(up, "_installed_distributions", lambda python: {"psutil": "7.2.2"})
    with pytest.raises(up.UpdateError, match="cannot be checked"):
        up._check_installation_packages(release, base)


@pytest.mark.parametrize("line", [
    "--hash=sha256:" + "a" * 64, "--index-url https://x/simple", "   --find-links wheels", "-i https://x",
    "--extra-index-url https://x", "--no-binary :all:", "-f wheels", "--only-binary=:all:", "--pre",
])
def test_options_without_effect_on_the_packages_stay_ignored(tmp_path, line):
    folder = write_requirements(tmp_path, f"psutil==7.2.2\n{line}\n")
    assert up._requirements(folder) == {"psutil": "7.2.2"}


# ================================================== 4. versions PEP 440 sans packaging

@pytest.mark.parametrize("have,wanted", [
    ("2.0", "0!2.0"), ("0!2.0", "2.0"), ("1.0rc1", "1.0c1"), ("1.0rc1", "1.0-rc.1"), ("1.0a1", "1.0alpha1"),
    ("1.0b2", "1.0beta2"), ("1.0rc1", "1.0pre1"), ("1.0rc1", "1.0preview1"), ("1.0.dev0", "1.0dev"),
    ("1.0.post1", "1.0-1"), ("1.0.post1", "1.0rev1"), ("1.0.post1", "1.0-r1"), ("1.0.post", "1.0post0"),
    ("1.0+cpu.1", "1.0+cpu-1"), ("1.0+cpu_1", "1.0+cpu.1"), ("1.0+CPU", "1.0+cpu"), ("1.0RC1", "1.0rc1"),
    ("1.0_rc_1", "1.0rc1"), ("v1.0", "1.0"), ("1.0a", "1.0a0"), ("1.0.0", "1.0"), ("1.0", "1.0.0"),
    ("1.0.0+cpu", "1.0+cpu"), ("1.0+cpu", "1.0"), ("1.0", "1.0.0.0"), ("1!1.0", "1!1.0.0"), ("1.01", "1.1"),
    ("7.2.2", "7.*"), ("7.0rc1", "7.*"), ("7", "7.*"), ("7.2.2", "7.2.*"), ("1.0+x", "1.0.*"),
])
def test_equivalent_spellings_of_a_version_are_equal(monkeypatch, have, wanted):
    no_packaging(monkeypatch)
    assert up._same_version(have, wanted) is True


@pytest.mark.parametrize("have,wanted", [
    ("1.0rc1", "1.0"), ("1.0", "1.0rc1"), ("1.0.post1", "1.0"), ("1.0", "1.0.post1"), ("70.1", "7.*"), ("8.0", "7.*"),
    ("1!2.0", "2.0"), ("2.0", "1!2.0"), ("1.0a1", "1.0b1"), ("1.0rc1", "1.0rc2"), ("1.0.dev1", "1.0.dev2"),
    ("1.0", "1.0+cpu"), ("1.0+cpu.1", "1.0+cpu.2"), ("2.0.1", "2.0.10"), ("1.0.post1", "1.0.post2"),
    ("1.0.dev0", "1.0"), ("1.0a1", "1.0"), ("1.0", "1.0.1"),
])
def test_different_versions_stay_different(monkeypatch, have, wanted):
    no_packaging(monkeypatch)
    assert up._same_version(have, wanted) is False


def test_a_release_written_with_another_spelling_is_accepted_without_packaging(tmp_path, monkeypatch):
    no_packaging(monkeypatch)
    check(tmp_path, "a==0!2.0\nb==1.0rc1\nc==1.0a1\nd==1.0.post1\ne==1.0+cpu.1\n",
          {"a": "2.0", "b": "1.0c1", "c": "1.0alpha1", "d": "1.0-1", "e": "1.0+cpu-1"}, monkeypatch=monkeypatch)

"""M6 (N2): el plan Equipo con firmas. Reproduce el ataque de la auditoría (un lector que se
hace admin, cambia una contraseña y borra el registro) y comprueba que ahora se descarta."""
import json
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

import cv_sync as cvs


def _keys():
    priv, pub = cvs.new_member_keypair()
    return priv, pub, cvs.member_code(pub, cvs.sig_public(priv))


@pytest.fixture
def equipo(tmp_path):
    a_priv, a_pub, _ = _keys()
    l_priv, l_pub, l_code = _keys()
    e_priv, e_pub, e_code = _keys()
    team = cvs.TeamVault.create(tmp_path, "Ventas", a_pub, "Admin", "a@x.co", admin_priv=a_priv)
    team.upsert({"service": "Banco", "username": "empresa", "password": "original"})
    team.add_member(l_code, "Lector", "l@x.co", "lector")
    team.add_member(e_code, "Editora", "e@x.co", "editor")
    team.save_merged(a_priv)
    trusts = {}
    for name, priv in (("admin", a_priv), ("lector", l_priv), ("editora", e_priv)):
        trusts[name] = cvs.TeamVault.open(team.path, priv).trust     # cada app guarda su lista confiable
    return dict(path=team.path, a=a_priv, l=l_priv, e=e_priv, trust=trusts)


def _raw_write(path, priv, mutate):
    """Lo que haría un miembro con un script: descifra con la clave del equipo, cambia y reescribe."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    my_pub = cvs.X25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(
        cvs.serialization.Encoding.Raw, cvs.serialization.PublicFormat.Raw)
    key = cvs.unseal(data["keys"][cvs.fingerprint(my_pub)], priv)
    payload = json.loads(Fernet(key).decrypt(data["ciphertext"].encode()))
    mutate(payload)
    data["ciphertext"] = Fernet(key).encrypt(json.dumps(payload).encode()).decode()
    Path(path).write_text(json.dumps(data), encoding="utf-8")


def test_ataque_de_la_auditoria_ya_no_funciona(equipo):
    lector_fp = cvs.fingerprint(cvs.X25519PrivateKey.from_private_bytes(equipo["l"]).public_key().public_bytes(
        cvs.serialization.Encoding.Raw, cvs.serialization.PublicFormat.Raw))

    def ataque(p):
        p["roster"]["members"][lector_fp]["role"] = "admin"     # se hace admin
        p["members"][lector_fp]["role"] = "admin"
        p["entries"][0]["password"] = "cambiada-por-lector"     # cambia una contraseña
        p["activity"] = []                                      # borra el registro
    _raw_write(equipo["path"], equipo["l"], ataque)
    admin = cvs.TeamVault.open(equipo["path"], equipo["a"], equipo["trust"]["admin"])
    assert admin.members[lector_fp]["role"] == "lector"         # la lista alterada se ignora
    assert admin.roster_tampered
    assert all(e["password"] != "cambiada-por-lector" for e in admin.entries)
    assert admin.rejected >= 1


def test_lector_firmando_con_su_propia_clave_tambien_se_descarta(equipo):
    lector = cvs.TeamVault.open(equipo["path"], equipo["l"], equipo["trust"]["lector"])
    entry = dict(lector.entries[0], password="hackeada", by=lector.my_fp, sig="",
                 updated_at="2099-01-01 00:00:00")
    entry["sig"] = cvs.sign_obj(equipo["l"], lector._entry_obj(entry))   # firma auténtica… de un lector
    _raw_write(equipo["path"], equipo["l"], lambda p: p.__setitem__("entries", [entry]))
    admin = cvs.TeamVault.open(equipo["path"], equipo["a"], equipo["trust"]["admin"])
    assert not any(e["password"] == "hackeada" for e in admin.entries)


def test_lista_firmada_por_un_no_admin_se_rechaza(equipo):
    lector = cvs.TeamVault.open(equipo["path"], equipo["l"], equipo["trust"]["lector"])
    roster = json.loads(json.dumps(lector.roster))
    roster["members"][lector.my_fp]["role"] = "admin"
    roster["version"] += 5
    roster["signer"] = lector.my_fp
    roster["sig"] = cvs.sign_obj(equipo["l"], lector._roster_obj(roster))   # "admin" solo en su propia lista
    _raw_write(equipo["path"], equipo["l"], lambda p: p.__setitem__("roster", roster))
    editora = cvs.TeamVault.open(equipo["path"], equipo["e"], equipo["trust"]["editora"])
    assert editora.members[lector.my_fp]["role"] == "lector"


def test_editora_si_puede_y_el_admin_ve_su_cambio(equipo):
    editora = cvs.TeamVault.open(equipo["path"], equipo["e"], equipo["trust"]["editora"])
    uid = editora.entries[0]["uid"]
    editora.upsert(dict(editora.entries[0], password="nueva-de-editora"))
    editora.save_merged(equipo["e"])
    admin = cvs.TeamVault.open(equipo["path"], equipo["a"], equipo["trust"]["admin"])
    assert [e["password"] for e in admin.entries] == ["nueva-de-editora"] and admin.rejected == 0
    assert any(ev["action"] == "editó" for ev in admin.activity)
    # borrado firmado por la editora: se respeta
    editora = cvs.TeamVault.open(equipo["path"], equipo["e"], equipo["trust"]["editora"])
    editora.delete(uid); editora.save_merged(equipo["e"])
    assert cvs.TeamVault.open(equipo["path"], equipo["a"], equipo["trust"]["admin"]).entries == []


def test_codigo_cvm1_registra_la_firma_con_el_admin(tmp_path):
    a_priv, a_pub, _ = _keys()
    b_priv, b_pub, _ = _keys()
    team = cvs.TeamVault.create(tmp_path, "Viejo", a_pub, "Admin", "", admin_priv=a_priv)
    team.add_member(cvs.member_code(b_pub), "Beto", "", "editor")          # código antiguo, sin firma
    team.save_merged(a_priv)
    beto = cvs.TeamVault.open(team.path, b_priv)
    assert beto.signature_pending
    with pytest.raises(cvs.SyncError):
        beto.upsert({"service": "x", "password": "y"})
    cvs.TeamVault.open(team.path, a_priv, team.trust)                     # el admin abre: registra la firma
    beto = cvs.TeamVault.open(team.path, b_priv, beto.trust)
    assert not beto.signature_pending
    beto.upsert({"service": "Correo", "password": "z"}); beto.save_merged(b_priv)
    assert [e["service"] for e in cvs.TeamVault.open(team.path, a_priv, team.trust).entries] == ["Correo"]


def test_archivo_antiguo_se_migra_al_abrirlo_el_admin(tmp_path):
    a_priv, a_pub, _ = _keys()
    team = cvs.TeamVault.create(tmp_path, "Antiguo", a_pub, "Admin", "")    # sin clave privada = formato v1
    team.payload["entries"].append({"uid": "1", "service": "Viejo", "password": "p",
                                    "updated_at": cvs.utc_now()})
    team._save_raw()
    assert json.loads(team.path.read_text())["format"] == cvs.TEAM_FORMAT_V1
    migrated = cvs.TeamVault.open(team.path, a_priv)
    assert json.loads(team.path.read_text())["format"] == cvs.TEAM_FORMAT
    assert [e["service"] for e in cvs.TeamVault.open(team.path, a_priv, migrated.trust).entries] == ["Viejo"]


def test_quitar_miembro_sigue_rotando_la_clave(equipo):
    admin = cvs.TeamVault.open(equipo["path"], equipo["a"], equipo["trust"]["admin"])
    lector_fp = next(fp for fp, m in admin.members.items() if m["role"] == "lector")
    admin.remove_member(lector_fp); admin.save_merged(equipo["a"])
    with pytest.raises(cvs.SyncError):
        cvs.TeamVault.open(equipo["path"], equipo["l"], equipo["trust"]["lector"])

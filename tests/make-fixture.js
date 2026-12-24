// SPDX-License-Identifier: MIT
// Writes tests/fixture.json: a made-up vault, encrypted with Node's own crypto the way Bitwarden's
// apps do it, so the C++ code is checked against an independent implementation.
// Run by hand when the test vault changes: node tests/make-fixture.js
const c = require('crypto'), fs = require('fs'), path = require('path');
const email = 'test@example.com', password = 'correct horse \u0151 battery', iterations = 5000;
const master = c.pbkdf2Sync(password, email, iterations, 32, 'sha256');
// HKDF-Expand only (one block)
const expand = (key, info) => c.createHmac('sha256', key).update(info + '\x01').digest();
const enc = (key, plain) => {
  const iv = c.randomBytes(16), a = c.createCipheriv('aes-256-cbc', key.subarray(0, 32), iv);
  const data = Buffer.concat([a.update(plain), a.final()]);
  const mac = c.createHmac('sha256', key.subarray(32)).update(iv).update(data).digest();
  return `2.${iv.toString('base64')}|${data.toString('base64')}|${mac.toString('base64')}`;
};
const user = c.randomBytes(64), org = c.randomBytes(64), own = c.randomBytes(64);
const rsa = c.generateKeyPairSync('rsa', { modulusLength: 2048 });
const u = s => enc(user, s), o = s => enc(org, s), w = s => enc(own, s);
const base = { deletedDate: null, revisionDate: '2026-12-01T10:20:30.1234567Z', edit: true, archivedDate: null, passwordHistory: null, favorite: false, reprompt: 0, organizationId: null, folderId: null, key: null,
  viewPassword: true, notes: null, fields: null, login: null, card: null, identity: null, secureNote: null, sshKey: null, data: null };
const sync = {
  object: 'sync',
  profile: { email, privateKey: enc(user, rsa.privateKey.export({ type: 'pkcs8', format: 'der' })),
    organizations: [{ id: 'org-1', name: 'Org', key: '4.' + c.publicEncrypt(
      { key: rsa.publicKey, padding: c.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha1' }, org).toString('base64') }] },
  folders: [{ id: 'f-1', name: u('Bank') }],
  ciphers: [
    { ...base, id: '11', type: 1, name: w('Editable'), key: enc(user, own), folderId: 'f-1', favorite: true, reprompt: 1,
      notes: w('old notes'), attachments: [{ id: 'a', fileName: w('file') }], data: '{"Name":"old"}', collectionIds: [],
      fields: [{ type: 1, name: w('Hidden'), value: w('keep me'), linkedId: null }, { type: 3, name: w('L'), value: null, linkedId: 100 }],
      passwordHistory: [1, 2, 3, 4, 5].map(n => ({ password: w('older ' + n), lastUsedDate: `2026-0${n}-01T00:00:00Z` })),
      login: { uri: w('https://a.example'), username: w('user'), password: w('old password'), passwordRevisionDate: '2026-05-01T00:00:00Z',
        totp: w('GEZDGNBVGY3TQOJQ'), autofillOnPageLoad: true,
        uris: [{ uri: w('https://a.example'), uriChecksum: w('x'), match: 3 }, { uri: w('https://b.example'), uriChecksum: w('y'), match: null }],
        fido2Credentials: [{ credentialId: w('passkey'), counter: w('0'), creationDate: '2026-02-02T00:00:00Z' }] } },
    { ...base, id: '1', type: 1, name: u('\u00c1ruh\u00e1z'), favorite: true, folderId: 'f-1', notes: u('line 1\nline "2"'),
      fields: [{ type: 0, name: u('Plain'), value: u('v1') }, { type: 1, name: u('Hidden'), value: u('v2') },
        { type: 2, name: u('Flag'), value: u('true') }, { type: 3, name: u('Linked'), value: null, linkedId: 100 }],
      login: { username: u('akos'), password: u('p\u0151ss w\u00f6rd'), totp: u('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'),
        uris: [{ uri: u('https://shop.example.com/login'), match: null }] } },
    { ...base, id: '2', type: 1, name: w('Own key item'), key: enc(user, own), reprompt: 1,
      login: { username: w('second'), password: w('own-key-password'), totp: null, uris: null } },
    { ...base, id: '3', type: 1, name: o('Shared'), organizationId: 'org-1', viewPassword: false,
      login: { username: o('team'), password: o('not for you'), totp: o('GEZDGNBVGY3TQOJQ'), uris: [] } },
    { ...base, id: '4', type: 3, name: u('Card'), card: { cardholderName: u('A B'), brand: u('Visa'),
      number: u('4111111111111111'), expMonth: u('4'), expYear: u('2030'), code: u('123') } },
    { ...base, id: '5', type: 2, name: u('Note'), notes: u('secret note'), secureNote: { type: 0 } },
    { ...base, id: '6', type: 1, name: u('Trash'), deletedDate: '2026-01-01T00:00:00Z', login: { password: u('x') } },
    { ...base, id: '7', type: 1, name: null, data: JSON.stringify({ Name: u('Only data'), Username: u('dataman'),
      Password: u('data-password'), Uris: [{ Uri: u('https://data.example.com') }] }) },
    { ...base, id: '8', type: 1, name: null, data: JSON.stringify({ format_version: 1, blob: 'x' }) },
    { ...base, id: '9', type: 1, name: u('Other org'), organizationId: 'org-2', login: {} },
    { ...base, id: '10', type: 4, name: u('Me'), identity: { firstName: u('\u00c1kos'), lastName: u('Teszt'), ssn: u('111') } },
  ],
};
const stretched = Buffer.concat([expand(master, 'enc'), expand(master, 'mac')]);
fs.writeFileSync(path.join(__dirname, 'fixture.json'), JSON.stringify({ email, password, iterations,
  passwordHash: c.pbkdf2Sync(master, password, 1, 32, 'sha256').toString('base64'),
  wrappedUserKey: enc(stretched, user), sync }, null, 1) + '\n');

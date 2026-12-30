import {checkCmsInput, heldDocument} from './cms.mjs';
import {Malformed, dotted, integerContent, tlv} from './der.mjs';
import {algorithm, checkSignerInfo, readReturnedSignature} from './signerinfo.mjs';
import {checkValidity} from './validity.mjs';

// The SignedData (RFC 5652 section 5.1) that the client assembles around its SignerInfo, as standard base64 of the DER encoding of a ContentInfo, against the
// held state of signresult.mjs with the member cms of cms.mjs. No other check of this component calls it. The rules, in this order:
//   1. validity     checkValidity of the held state.
//   2. input        document-malformed of heldDocument, then checkCmsInput; a held state without cms is refused there.
//   2a. returned signature   the optional third argument comes from the accepted reply, outside the held state. If given, even as undefined, it must be
//                   canonical standard base64 text of at least one octet, or the result is returned-signature-malformed.
//   3. limit        at most LIMIT characters, tested before the text is decoded.
//   4. type         a ContentInfo SEQUENCE { contentType, content [0] } with id-signedData.
//   5. form         SEQUENCE { version, digestAlgorithms SET OF, encapContentInfo SEQUENCE { eContentType, eContent [0] OCTET STRING OPTIONAL },
//                   certificates [0] OPTIONAL, crls [1] OPTIONAL, signerInfos SET OF }, with nothing after it. That these elements have DER lengths, that
//                   the members of each SET OF are in the order of DER and that eContent is one primitive OCTET STRING are rules of this profile for the
//                   client; RFC 5652 lets a SignedData be BER. Lengths have at most three octets, which is enough for LIMIT, and digestAlgorithms has at
//                   most 65535 octets, and so have the two content types, because the time to read an identifier grows with the square of its length. No
//                   longer content type can fit: that of cms stands in the signed attributes, whose lengths have at most two octets. Nothing inside a
//                   certificate or a CRL is read.
//   6. choices      certificates of the type Certificate and no other revocation information. Each other choice of section 10.2 is not supported here;
//                   with some of them the version is 4 or 5.
//   7. signers      exactly one SignerInfo. Other numbers are correct in RFC 5652, but not what this client makes.
//   8. version      3 when the SignerInfo has version 3 or the content type is not id-data, or else 1. A SignerInfo whose version cannot be read is refused here.
//   9. digests      digestAlgorithms has the digest algorithm of cms, each time without parameters. RFC 5652 lets it be absent and lets a verifier refuse
//                   that. Other algorithms are read for their form only.
//   10. content type and 11. content   those of cms. An absent eContent is not refused, and the result says detached.
//   12. certificate   the selected one is among the certificates when there are any, octet for octet.
//   13. signer      checkSignerInfo, which reads lengths of at most two octets and compares the returned signature after verification when given.
// A consistent result has returnedSignature from checkSignerInfo, compared when the argument was given and not-compared when it was left out.
const LIMIT = 22369624, WIDE = 3, SIGNED_DATA = '1.2.840.113549.1.7.2', DATA = '1.2.840.113549.1.7.1';
const need = (condition, why) => {if (!condition) throw new Malformed(why);};
const body = (der, node) => der.subarray(node.start, node.end), whole = (der, node) => der.subarray(node.off, node.end);

// The members of an element one after the other. There can be millions, so no caller collects them.
function* each(der, node) {
  for (let off = node.start; off < node.end;) {
    const child = tlv(der, off, node.end, WIDE);
    yield child;
    off = child.next;
  }
}
// The members of a SET OF in the order of DER (X.690 section 11.6). No element is the start of another one, so nothing has to be padded.
function* setOf(der, node) {
  let last = null;
  for (const child of each(der, node)) {
    const now = whole(der, child);
    need(last === null || Buffer.compare(last, now) <= 0, 'SET OF order');
    last = now;
    yield child;
  }
}
// Reads the members of an element one at a time, and gives undefined after the last one.
function reader(der, node) {
  const members = each(der, node);
  return () => members.next().value;
}
// An OBJECT IDENTIFIER in dotted form.
function identifier(der, node, why) {
  need(node?.tag === 0x06 && node.end - node.start < 0x10000, why);
  return dotted(body(der, node));
}
// The only member of an element, with this tag.
function only(der, node, tag, why) {
  const child = tlv(der, node.start, node.end, WIDE);
  need(child.tag === tag && child.next === node.end, why);
  return child;
}

// The fields of a SignedData, null when it is malformed, or only its type when that is another one.
function readSignedData(text, certificate) {
  if (typeof text !== 'string') return null;
  const der = Buffer.from(text, 'base64');
  if (der.toString('base64') !== text) return null;
  try {
    const part = reader(der, only(der, {start: 0, end: der.length}, 0x30, 'ContentInfo'));
    if (identifier(der, part(), 'contentType') !== SIGNED_DATA) return {other: true};
    const content = part();
    need(content?.tag === 0xa0 && part() === undefined, 'content');
    const next = reader(der, only(der, content, 0x30, 'SignedData'));
    const version = next(), digests = next(), encapsulated = next();
    need(version?.tag === 0x02, 'version');
    integerContent(body(der, version));
    need(digests?.tag === 0x31 && digests.end - digests.start < 0x10000, 'digestAlgorithms');
    const out = {version: body(der, version), digests: [], content: null, certificate: null, unsupported: false, signers: 0, signerInfo: null};
    for (const x of setOf(der, digests)) out.digests.push(algorithm(der, x));
    need(encapsulated?.tag === 0x30, 'encapContentInfo');
    const field = reader(der, encapsulated);
    out.contentType = identifier(der, field(), 'eContentType');
    const explicit = field();
    if (explicit) {
      need(explicit.tag === 0xa0 && field() === undefined, 'eContent');
      out.content = body(der, only(der, explicit, 0x04, 'eContent'));
    }
    let member = next();
    if (member?.tag === 0xa0) {
      out.certificate = false;
      for (const x of setOf(der, member)) {
        need(x.tag === 0x30 || x.tag >= 0xa0 && x.tag <= 0xa3, 'CertificateChoices');
        if (x.tag !== 0x30) out.unsupported = true;
        if (whole(der, x).equals(certificate)) out.certificate = true;
      }
      member = next();
    }
    if (member?.tag === 0xa1) {
      for (const x of setOf(der, member)) {
        need(x.tag === 0x30 || x.tag === 0xa1, 'RevocationInfoChoice');
        if (x.tag !== 0x30) out.unsupported = true;
      }
      member = next();
    }
    need(member?.tag === 0x31, 'signerInfos');
    for (const x of setOf(der, member)) {
      need(x.tag === 0x30, 'SignerInfo');
      if (out.signers++ === 0) out.signerInfo = whole(der, x);
    }
    need(next() === undefined, 'SignedData');
    return out;
  } catch (e) {
    if (e instanceof Malformed) return null;
    throw e;
  }
}

// The content of the version of a SignerInfo, or null when it does not start with an INTEGER in DER.
function signerVersion(der) {
  try {
    const top = tlv(der, 0, der.length, WIDE), version = tlv(der, top.start, top.end, WIDE);
    if (version.tag !== 0x02) return null;
    integerContent(body(der, version));
    return body(der, version);
  } catch (e) {
    if (e instanceof Malformed) return null;
    throw e;
  }
}

export function checkSignedData(held, signedData, ...returned) {
  const validity = checkValidity(held.request, held.response, held.now, held.settings);
  if (validity.result !== 'valid') return {result: validity.result};
  const {cms} = held, document = heldDocument(held);
  if (document === null) return {result: 'document-malformed'};
  const input = checkCmsInput(document, cms, validity.algo);
  if (input.result !== 'cms-consistent') return input;
  if (returned.length && readReturnedSignature(returned[0]) === null) return {result: 'returned-signature-malformed'};
  if (typeof signedData === 'string' && signedData.length > LIMIT) return {result: 'signed-data-over-limit'};
  const data = readSignedData(signedData, Buffer.from(held.response.cert.certificates[0], 'base64'));
  if (data === null) return {result: 'signed-data-malformed'};
  if (data.other) return {result: 'signed-data-type-mismatch'};
  if (data.unsupported) return {result: 'signed-data-unsupported'};
  if (data.signers !== 1) return {result: 'signed-data-signer-count'};
  const {signerInfo} = data, inside = signerVersion(signerInfo), three = Buffer.from([3]);
  if (inside === null) return {result: 'signer-info-malformed'};
  if (!data.version.equals(inside.equals(three) || data.contentType !== DATA ? three : Buffer.from([1]))) return {result: 'signed-data-version-mismatch'};
  const digests = data.digests.filter(x => x.identifier === cms.digestAlgorithm);
  if (digests.length === 0) return {result: 'signed-data-digest-missing'};
  if (digests.some(x => x.parameters)) return {result: 'signed-data-digest-parameters'};
  if (data.contentType !== cms.contentType) return {result: 'signed-data-content-type-mismatch'};
  if (data.content !== null && !data.content.equals(Buffer.from(cms.content, 'base64'))) return {result: 'signed-data-content-mismatch'};
  if (data.certificate === false) return {result: 'signed-data-certificate-missing'};
  const signer = checkSignerInfo(held, signerInfo.toString('base64'), ...returned);
  if (signer.result !== 'signer-info-consistent') return signer;
  return {result: 'signed-data-consistent', content: data.content === null ? 'detached' : 'present', certificate: data.certificate === null ? 'absent' : 'present', returnedSignature: signer.returnedSignature};
}

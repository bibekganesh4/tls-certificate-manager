"""Role-aware certificate inspection without exposing private material."""

from pathlib import Path

from ..models.inspection import (
    CertificateRole,
    CertificateTest,
    InspectionResult,
    TestStatus,
)
from ..security.pem import validate_certificate_pem
from .inspection_service import InspectionService
from .permission_service import is_private
from .validation_service import ValidationService
from .chain_service import ChainService, certificate_blocks


class CertificateTestService:
    def __init__(self, inspector=None, validator=None):
        self.inspector = inspector or InspectionService()
        self.validator = validator or ValidationService()

    @staticmethod
    def _test(name, passed, success, failure, action="") -> CertificateTest:
        return CertificateTest(
            name,
            TestStatus.PASS if passed else TestStatus.FAIL,
            success if passed else failure,
            "" if passed else action,
        )

    @staticmethod
    def _not_run(name, required_file) -> CertificateTest:
        return CertificateTest(
            name,
            TestStatus.NOT_RUN,
            f"Required file not selected: {required_file}.",
            f"Select the {required_file} to run this check.",
        )

    def run(
        self,
        selected_role: CertificateRole,
        certificate: Path,
        *,
        test_mode: str = "Required Certificate Tests",
        ca: Path | None = None,
        key: Path | None = None,
        csr: Path | None = None,
        chain: Path | None = None,
        pkcs12: Path | None = None,
        root_ca: Path | None = None,
        fullchain: Path | None = None,
        selected_ca_type: str | None = None,
        hierarchy_selection: str = "Auto-detect — default and recommended",
        manifest_issuing_ca_type: str = "",
        key_passphrase: str = "",
        pkcs12_passphrase: str = "",
    ) -> InspectionResult:
        summary = self.inspector.certificate_summary(certificate)
        tests = [CertificateTest("Certificate inspection", TestStatus.PASS, "Parsed successfully.")]
        role_matches = summary.role == selected_role
        if selected_role == CertificateRole.CA and selected_ca_type:
            role_matches = role_matches and (
                (selected_ca_type == "root" and summary.self_signed)
                or (selected_ca_type == "intermediate" and not summary.self_signed)
            )
        expected_role = (
            f"{selected_ca_type} CA" if selected_role == CertificateRole.CA and selected_ca_type else selected_role.value
        )
        tests.append(
            self._test(
                "Certificate role detected",
                role_matches,
                f"Detected {expected_role} certificate as expected.",
                f"Selected {expected_role}, but detected {'Root CA' if summary.role == CertificateRole.CA and summary.self_signed else 'Intermediate CA' if summary.role == CertificateRole.CA else summary.role.value}.",
                "Select the correct inspection mode or choose the correct certificate.",
            )
        )
        if test_mode != "Inspection Only":
            tests.extend(self._required_tests(selected_role, summary, certificate, selected_ca_type))
        if test_mode == "Complete Validation":
            tests.extend(
                self._optional_tests(
                    selected_role,
                    certificate,
                    ca,
                    key,
                    csr,
                    chain,
                    pkcs12,
                    key_passphrase,
                    pkcs12_passphrase,
                    root_ca,
                    fullchain,
                    hierarchy_selection,
                    manifest_issuing_ca_type,
                )
            )
        advanced = self.inspector.inspect_certificate(certificate).text
        if csr:
            try:
                advanced += "\n\nCSR DETAILS\n" + self.inspector.inspect_file(csr)
            except Exception as exc:
                advanced += f"\n\nCSR diagnostic unavailable: {type(exc).__name__}"
        if pkcs12:
            try:
                diagnostic = self.inspector.inspect_pkcs12(pkcs12, pkcs12_passphrase)
                advanced += "\n\nPKCS#12 DIAGNOSTICS\n" + str(diagnostic["diagnostics"])
            except Exception as exc:
                advanced += f"\n\nPKCS#12 diagnostic unavailable: {type(exc).__name__}"
        selected_file_type = (
            f"{selected_ca_type.title()} Certificate Authority Files"
            if selected_role == CertificateRole.CA and selected_ca_type
            else f"{selected_role.value.title()} Certificate Files"
        )
        result = InspectionResult(selected_role, summary, tests, advanced, selected_file_type)
        result.tests.append(
            CertificateTest(
                f"Overall {'Intermediate CA' if selected_role == CertificateRole.CA and not summary.self_signed else 'Root CA' if selected_role == CertificateRole.CA else selected_role.value} result",
                result.overall_status,
                "All mandatory checks passed."
                if result.overall_status == TestStatus.PASS
                else "Review failed or warning checks and their corrective actions.",
            )
        )
        return result

    def _required_tests(self, role, summary, certificate, selected_ca_type=None):
        tests = []
        tests.append(
            self._test(
                "Basic Constraints critical",
                summary.basic_constraints_critical,
                "Basic Constraints is critical.",
                "Basic Constraints is not critical.",
                "Issue a replacement certificate with critical Basic Constraints.",
            )
        )
        tests.append(
            self._test(
                "CA constraint",
                summary.is_ca == (role == CertificateRole.CA),
                "CA constraint matches the selected role.",
                "CA constraint does not match the selected role.",
                "Use a certificate issued with the correct CA:TRUE/CA:FALSE constraint.",
            )
        )
        usage = " ".join(summary.key_usage)
        eku = " ".join(summary.extended_key_usage)
        required_usage = (
            ("Certificate Sign", "CRL Sign")
            if role == CertificateRole.CA
            else ("Digital Signature", "Key Encipherment")
        )
        for item in required_usage:
            tests.append(
                self._test(
                    f"{item} usage",
                    item in usage,
                    f"{item} is present.",
                    f"{item} is missing.",
                    "Issue a replacement certificate with the required Key Usage.",
                )
            )
        if role in {CertificateRole.SERVER, CertificateRole.CLIENT}:
            expected = "TLS Web Server Authentication" if role == CertificateRole.SERVER else "TLS Web Client Authentication"
            tests.append(
                self._test(
                    f"{role.value}Auth EKU",
                    expected in eku,
                    f"{expected} is present.",
                    f"{expected} is missing.",
                    f"Issue a replacement {role.value} certificate with the correct EKU.",
                )
            )
        if role == CertificateRole.SERVER:
            tests.append(
                self._test(
                    "SAN present",
                    bool(summary.dns_sans or summary.ip_sans),
                    "At least one DNS or IP SAN is present.",
                    "No DNS or IP SAN is present.",
                    "Issue a server certificate containing every hostname/IP clients use.",
                )
            )
        tests.append(self._key_policy(summary.public_key_algorithm, summary.public_key_size))
        tests.append(
            self._test(
                "Validity",
                summary.currently_valid,
                f"Currently valid; {summary.remaining_days} day(s) remaining.",
                "Certificate is expired, not yet valid, or has invalid dates.",
                "Renew the certificate or correct the system clock.",
            )
        )
        tests.append(
            self._test(
                "Fingerprint",
                bool(summary.sha256_fingerprint),
                "SHA-256 fingerprint is available.",
                "SHA-256 fingerprint is unavailable.",
            )
        )
        try:
            validate_certificate_pem(certificate)
            pem_ok = True
        except Exception:
            pem_ok = False
        tests.append(
            self._test(
                "PEM format",
                pem_ok,
                "Standard single-certificate PEM encoding.",
                "Input is not standard single-certificate PEM.",
                "Convert the certificate to standard PEM with Unix line endings.",
            )
        )
        if role == CertificateRole.CA:
            expected_root = summary.self_signed if selected_ca_type is None else selected_ca_type == "root"
            tests.append(self._test(
                "Root CA role" if expected_root else "Intermediate CA role",
                summary.self_signed == expected_root,
                "Certificate CA type matches the selected workflow.",
                "Certificate CA type does not match the selected workflow.",
                "Choose the matching Root or Intermediate CA workflow.",
            ))
            if expected_root:
                valid, _ = self.validator.verify_chain(certificate, certificate)
                tests.append(self._test("Self-signed verification", valid, "The Root CA is self-issued and its signature verifies.", "The Root CA self-signature is invalid.", "Select a valid Root CA certificate."))
                tests.append(self._test("Root CA path length", summary.path_length is None or summary.path_length >= 1, f"Root CA path length permits {summary.path_length if summary.path_length is not None else 'an unspecified number of'} intermediate level(s).", "Root CA path length does not permit the recommended intermediate level.", "Use a Root CA with pathlen:1 for the recommended hierarchy."))
            else:
                tests.append(self._test("Not self-signed", not summary.self_signed, "Intermediate CA is issued by a separate parent CA.", "The selected certificate is self-signed.", "Choose an Intermediate CA certificate signed by a Root CA."))
                tests.append(self._test("Intermediate CA path length", summary.path_length == 0, "Intermediate CA has pathlen:0.", f"Intermediate CA path length is {summary.path_length!r}, expected 0.", "Reissue the Intermediate CA with critical CA:TRUE, pathlen:0."))
        return tests

    @staticmethod
    def _key_policy(algorithm, size):
        if "rsa" not in algorithm.lower():
            return CertificateTest("Key policy", TestStatus.FAIL, f"Unsupported key algorithm: {algorithm}.")
        if size and size >= 3072:
            return CertificateTest("RSA key policy", TestStatus.PASS, f"RSA {size}-bit meets policy.")
        if size == 2048:
            return CertificateTest("RSA key policy", TestStatus.WARNING, "RSA 2048-bit is accepted but below the preferred 3072-bit policy.", "Use RSA 3072-bit or stronger at renewal.")
        return CertificateTest("RSA key policy", TestStatus.FAIL, f"RSA {size or 0}-bit is below policy.", "Replace it with RSA 3072-bit or stronger.")

    def detect_issuing_hierarchy(
        self,
        certificate: Path,
        issuing_ca: Path | None,
        root_ca: Path | None = None,
        chain: Path | None = None,
        manifest_issuing_ca_type: str = "",
    ) -> tuple[str, bool, str]:
        if issuing_ca is None:
            return "unknown", False, "Issuing CA certificate not selected."
        leaf = self.inspector.certificate_summary(certificate)
        issuer = self.inspector.certificate_summary(issuing_ca)
        if not issuer.is_ca:
            return "unknown", False, "Selected issuing certificate does not contain CA:TRUE."
        if leaf.issuer != issuer.subject:
            return "unknown", False, "Selected issuing CA subject does not match the certificate issuer."
        detected = "root" if issuer.self_signed else "intermediate"
        if manifest_issuing_ca_type in {"root", "intermediate"} and manifest_issuing_ca_type != detected:
            return detected, False, "Manifest issuing CA type conflicts with the X.509 certificate properties."
        if detected == "root" and root_ca:
            selected_root = self.inspector.certificate_summary(root_ca)
            if not selected_root.is_ca or not selected_root.self_signed:
                return detected, False, "Selected Root CA certificate is not a self-signed CA."
            if selected_root.sha256_fingerprint != issuer.sha256_fingerprint:
                return detected, False, "Selected Root CA differs from the certificate's direct issuer."
        if detected == "intermediate" and chain:
            try:
                certificate_blocks(chain)
            except Exception:
                return detected, False, "CA chain is malformed or contains duplicate certificates."
        return detected, True, ""

    @staticmethod
    def _selected_hierarchy(value: str) -> str:
        if value.startswith("Direct Root"):
            return "root"
        if value.startswith("Intermediate"):
            return "intermediate"
        return "auto"

    def _optional_tests(self, role, certificate, ca, key, csr, chain, p12, key_pass, p12_pass, root_ca=None, fullchain=None, hierarchy_selection="Auto-detect — default and recommended", manifest_issuing_ca_type=""):
        tests = []
        if role != CertificateRole.CA:
            detected, detection_valid, detection_detail = self.detect_issuing_hierarchy(
                certificate, ca, root_ca, chain, manifest_issuing_ca_type
            )
            selected = self._selected_hierarchy(hierarchy_selection)
            selection_matches = selected == "auto" or selected == detected
            detection_ok = detection_valid and selection_matches
            detected_label = "Direct Root CA" if detected == "root" else "Intermediate CA" if detected == "intermediate" else "Unknown"
            failure = (
                "Selected issuing hierarchy does not match the certificate issuer."
                if detection_valid and not selection_matches
                else detection_detail or "Issuing CA hierarchy could not be detected."
            )
            tests.append(self._test(
                "Issuing CA type detected",
                detection_ok,
                f"Detected {detected_label} hierarchy from X.509 certificate properties.",
                failure,
                "Choose Auto-detect or select the hierarchy matching the certificate issuer.",
            ))
            if ca:
                issuer = self.inspector.certificate_summary(ca)
                purpose = "sslserver" if role == CertificateRole.SERVER else "sslclient"
                if issuer.is_ca and not issuer.self_signed:
                    if root_ca:
                        valid, detail = self.validator.verify_issuing_ca(ca, root_ca, chain)
                        tests.append(self._test("Verification against issuing Intermediate CA", valid, "Issuing Intermediate CA verifies against the selected Root CA.", detail.strip() or "Issuing Intermediate CA verification failed.", "Select the Intermediate CA that issued this certificate and its Root CA."))
                    else:
                        tests.append(self._test("Verification against issuing Intermediate CA", False, "", "Root CA certificate not selected.", "Select the Root CA certificate that issued the Intermediate CA."))
                else:
                    valid, detail = self.validator.verify_leaf_hierarchy(certificate, ca, root_ca, chain, purpose)
                    tests.append(self._test("Verification against issuing Root CA", valid, "Certificate verifies directly against the selected Root CA.", detail.strip() or "Root CA verification failed.", "Select the Root CA that directly issued this certificate."))
                valid, detail = self.validator.verify_leaf_hierarchy(
                    certificate, ca, root_ca, chain, purpose
                )
                success = (
                    "Certificate verifies directly to the Root CA."
                    if issuer.self_signed
                    else "Certificate verifies through the Intermediate CA certificate(s) to the Root CA."
                )
                tests.append(self._test("Complete chain verification to Root CA", valid, success, detail.strip() or "Complete chain verification failed.", "Select the Root CA certificate that issued the Intermediate CA."))
            else:
                tests.append(self._not_run("Verification against issuing CA", "issuing CA certificate"))
                tests.append(self._not_run("Complete chain verification to Root CA", "issuing CA certificate"))
        elif not self.inspector.certificate_summary(certificate).self_signed:
            if ca:
                valid, detail = self.validator.verify_chain(certificate, ca)
                tests.append(self._test("Root CA verification", valid, "Intermediate CA verifies against the selected Root CA.", detail.strip() or "Root CA verification failed.", "Select the Root CA that issued this Intermediate CA."))
                intermediate_summary = self.inspector.certificate_summary(certificate)
                root_summary = self.inspector.certificate_summary(ca)
                tests.append(self._test("Issuer/subject continuity", intermediate_summary.issuer == root_summary.subject, "Intermediate issuer equals Root subject.", "Intermediate issuer does not equal the selected Root subject.", "Select the Root CA that issued this Intermediate CA."))
                def normalise(value: str) -> str:
                    return "".join(
                        character
                        for character in value.upper()
                        if character in "0123456789ABCDEF"
                    )

                aki = normalise(intermediate_summary.authority_key_identifier.removeprefix("keyid:"))
                ski = normalise(root_summary.subject_key_identifier)
                tests.append(self._test("AKI/SKI relationship", bool(aki and ski and (aki == ski or aki.endswith(ski))), "Intermediate AKI corresponds to Root SKI.", "Intermediate AKI does not correspond to Root SKI.", "Select the correct Root CA or reissue the Intermediate CA."))
            else:
                tests.append(self._not_run("Root CA verification", "Root CA certificate"))
        if key:
            try:
                matched = self.validator.certificate_matches_key(certificate, key, key_pass)
            except Exception:
                matched = False
            tests.append(self._test("Certificate/key match", matched, "Certificate and key match.", "Certificate and key do not match or the passphrase is incorrect.", "Select the corresponding key and correct passphrase."))
            if role == CertificateRole.SERVER:
                tests.append(self._test("Private-key permissions", is_private(key), "Private key mode is 0600.", "Private key permissions are not 0600.", "Restrict the key to owner read/write permissions."))
        else:
            tests.append(self._not_run("Certificate/key match", "private key"))
        if role != CertificateRole.CA:
            if csr and key:
                try:
                    matched = self.validator.csr_matches_key(csr, key, key_pass)
                except Exception:
                    matched = False
                tests.append(self._test("CSR/key match", matched, "CSR and key match.", "CSR and key do not match.", "Select the CSR created from this private key."))
            else:
                tests.append(self._not_run("CSR/key match", "CSR and private key"))
        elif not self.inspector.certificate_summary(certificate).self_signed:
            if csr and key:
                try:
                    matched = self.validator.csr_matches_key(csr, key, key_pass)
                except Exception:
                    matched = False
                tests.append(self._test("Intermediate CSR/key match", matched, "Intermediate CSR and key match.", "Intermediate CSR and key do not match.", "Select the CSR created from this Intermediate CA key."))
            else:
                tests.append(self._not_run("Intermediate CSR/key match", "Intermediate CA CSR and private key"))
        if role == CertificateRole.CA:
            if chain:
                summary = self.inspector.certificate_summary(certificate)
                valid, detail = (
                    self.validator.verify_chain(certificate, ca)
                    if not summary.self_signed and ca
                    else self.validator.verify_chain(certificate, certificate)
                )
                tests.append(self._test("CA chain validation", valid, "CA chain verifies.", detail.strip() or "CA chain failed.", "Provide the correct ordered intermediate chain."))
                try:
                    block_count = len(certificate_blocks(chain))
                    expected_count = 1 if summary.self_signed else 2
                    ordered = block_count == expected_count and ChainService(self.inspector).validate_order(chain)
                except Exception:
                    ordered = False
                success = "Root chain contains one certificate." if summary.self_signed else "Chain contains Intermediate then Root exactly once."
                action = "Use a single Root certificate." if summary.self_signed else "Use a two-certificate chain ordered Intermediate then Root."
                tests.append(self._test("Chain order", ordered, success, "Chain is malformed, duplicated, or incorrectly ordered.", action))
            else:
                tests.append(self._not_run("CA chain validation", "optional CA chain"))
        elif chain:
            try:
                ordered = ChainService(self.inspector).validate_ca_chain(chain)
            except Exception:
                ordered = False
            tests.append(self._test("CA-chain order", ordered, "CA chain follows issuer-to-root order without duplicates.", "CA chain is malformed, duplicated, or out of order.", "Order the issuing Intermediate CA before the Root CA."))
        else:
            tests.append(self._not_run("CA-chain order", "optional CA chain"))
        if role == CertificateRole.SERVER:
            if fullchain:
                try:
                    ordered = ChainService(self.inspector).validate_server_fullchain(
                        fullchain, certificate
                    )
                except Exception:
                    ordered = False
                tests.append(self._test("Server full-chain order", ordered, "Full chain starts with the server certificate and excludes the Root CA.", "Server full chain is incorrectly ordered or contains the Root CA.", "Use server certificate followed by Intermediate CA certificate(s), without the Root CA."))
            else:
                tests.append(self._not_run("Server full-chain order", "optional server full-chain"))
        if role == CertificateRole.CLIENT:
            if p12:
                try:
                    data = self.inspector.inspect_pkcs12(p12, p12_pass)
                    tests.extend([
                        CertificateTest("PKCS#12 parsing", TestStatus.PASS, "Bundle parsed successfully."),
                        self._test("PKCS#12 certificate present", data["certificate"], "Certificate bag is present.", "Certificate bag is missing."),
                        self._test("PKCS#12 private key present", data["private_key"], "Private-key bag is present.", "Private-key bag is missing."),
                        self._test("PKCS#12 CA certificate present", data["ca_certificate"], "CA certificate bag is present.", "CA certificate bag is missing."),
                    ])
                except Exception:
                    tests.append(CertificateTest("PKCS#12 parsing", TestStatus.FAIL, "Bundle could not be parsed.", "Check the bundle and PKCS#12 passphrase."))
            else:
                tests.append(self._not_run("PKCS#12 parsing", "optional PKCS#12 bundle"))
        return tests

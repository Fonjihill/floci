package io.floci.aws.services.rolesanywhere;

import io.floci.aws.services.iam.ServiceRoleSessions;
import io.floci.aws.services.rolesanywhere.model.AttributeMapping;
import io.floci.aws.services.rolesanywhere.model.MappingRule;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.jboss.logging.Logger;

import javax.security.auth.x500.X500Principal;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * What a session takes from the certificate that authenticated it: its default name, its source identity and the
 * session tags a profile's attribute mappings select ({@code x509Subject/CN}, {@code x509Issuer/O},
 * {@code x509SAN/URI}), as the IAM Roles Anywhere User Guide's "trust model" and "Certificate attribute mapping" give
 * them.
 *
 * @param tags the session tags
 * @param unmapped the specifiers selected by a mapping whose value a session tag does not take, by certificate field
 */
record CertificateAttributes(Map<String, String> tags, Map<String, List<String>> unmapped) {

    static final String SUBJECT = "x509Subject";
    static final String ISSUER = "x509Issuer";
    static final String SAN = "x509SAN";
    static final String ALL = "*";
    static final String SAN_DNS = "DNS";
    static final String SAN_URI = "URI";
    static final String SAN_NAME = "Name/";

    private static final Logger LOG = Logger.getLogger(CertificateAttributes.class);

    /** The longest source identity that still takes the {@code CN=} prefix in front of the common name. */
    private static final int MAX_PREFIXED_IDENTITY = 64;
    private static final int GENERAL_NAME_DNS = 2;
    private static final int GENERAL_NAME_DIRECTORY = 4;
    private static final int GENERAL_NAME_URI = 6;

    /**
     * The attribute types {@code *} maps, by the names a certificate's distinguished name is written with (RFC 4514
     * section 3). The guide maps "all supported" names without listing them.
     */
    private static final Map<ASN1ObjectIdentifier, String> NAMES = Map.of(
            BCStyle.CN, "CN", BCStyle.L, "L", BCStyle.ST, "ST", BCStyle.O, "O", BCStyle.OU, "OU",
            BCStyle.C, "C", BCStyle.STREET, "STREET", BCStyle.DC, "DC", BCStyle.UID, "UID");

    /** "The default role session name [...] is the serial number of the X.509 certificate", hex-encoded. */
    static String defaultSessionName(X509Certificate certificate) {
        return certificate.getSerialNumber().toString(16);
    }

    /**
     * {@code CN=} and the subject's common name, the common name alone when the prefix does not fit beside it, or
     * {@code ID=} and the serial number for a subject without one.
     */
    static String sourceIdentity(X509Certificate certificate) {
        String commonName = value(certificate.getSubjectX500Principal(), BCStyle.CN);
        if (commonName == null) {
            String serial = certificate.getSerialNumber().toString(16);
            return "ID=" + (serial.length() % 2 == 0 ? serial : "0" + serial);
        }
        String prefixed = "CN=" + commonName;
        return prefixed.length() <= MAX_PREFIXED_IDENTITY ? prefixed : commonName;
    }

    static CertificateAttributes map(X509Certificate certificate, List<AttributeMapping> mappings) {
        CertificateAttributes attributes = new CertificateAttributes(new LinkedHashMap<>(), new LinkedHashMap<>());
        for (AttributeMapping mapping : mappings) {
            String field = mapping.getCertificateField();
            Map<String, String> values = switch (field) {
                case SUBJECT -> values(certificate.getSubjectX500Principal(), "");
                case ISSUER -> values(certificate.getIssuerX500Principal(), "");
                case SAN -> alternativeNames(certificate);
                default -> Map.of();
            };
            for (MappingRule rule : mapping.getMappingRules()) {
                attributes.add(field, rule.getSpecifier(), values);
            }
        }
        return attributes;
    }

    private void add(String field, String specifier, Map<String, String> values) {
        boolean all = specifier.endsWith(ALL);
        String prefix = all ? specifier.substring(0, specifier.length() - ALL.length()) : specifier;
        values.forEach((name, value) -> {
            boolean selected = all
                    ? name.startsWith(prefix) && NAMES.containsValue(name.substring(prefix.length()))
                    : name.equalsIgnoreCase(specifier);
            if (!selected) {
                return;
            }
            String key = field + "/" + name;
            if (ServiceRoleSessions.takesSessionTag(key, value)) {
                tags.put(key, value);
            } else {
                unmapped.computeIfAbsent(field, ignored -> new ArrayList<>()).add(name);
            }
        });
    }

    /** The value of the attributes of {@code type} in {@code name}, joined as a session tag's are; null for none. */
    static String value(X500Principal name, ASN1ObjectIdentifier type) {
        return values(name, "").get(NAMES.getOrDefault(type, type.getId()));
    }

    /**
     * The attributes of a distinguished name under {@code prefix} and their name, or their OID for a type without one
     * here, several of one type being "a single string, separating them with forward slashes (/) in the order they
     * appear in the certificate".
     */
    private static Map<String, String> values(X500Principal name, String prefix) {
        Map<String, String> values = new LinkedHashMap<>();
        for (RDN rdn : X500Name.getInstance(name.getEncoded()).getRDNs()) {
            for (AttributeTypeAndValue attribute : rdn.getTypesAndValues()) {
                ASN1Encodable value = attribute.getValue();
                if (value instanceof ASN1String text) {
                    String type = NAMES.getOrDefault(attribute.getType(), attribute.getType().getId());
                    values.merge(prefix + type, text.getString(), (first, next) -> first + "/" + next);
                }
            }
        }
        return values;
    }

    /** The first DNS name, URI and directory name of the subject alternative name extension. */
    private static Map<String, String> alternativeNames(X509Certificate certificate) {
        Map<String, String> values = new LinkedHashMap<>();
        Collection<List<?>> names;
        try {
            names = certificate.getSubjectAlternativeNames();
        } catch (CertificateParsingException e) {
            LOG.debugv("The subject alternative names of a certificate cannot be read: {0}", e.getMessage());
            return values;
        }
        if (names == null) {
            return values;
        }
        boolean directoryName = false;
        for (List<?> name : names) {
            int type = (Integer) name.getFirst();
            if (type == GENERAL_NAME_DNS) {
                values.putIfAbsent(SAN_DNS, (String) name.get(1));
            } else if (type == GENERAL_NAME_URI) {
                values.putIfAbsent(SAN_URI, (String) name.get(1));
            } else if (type == GENERAL_NAME_DIRECTORY && !directoryName) {
                directoryName = true;
                values.putAll(values(new X500Principal((String) name.get(1)), SAN_NAME));
            }
        }
        return values;
    }

    /** What AWS appends to a refused session's message when a mapping gave no tag; empty when each did. */
    String unmappedSuffix() {
        if (unmapped.isEmpty()) {
            return "";
        }
        return String.format(Locale.ROOT,
                ". Some attributes failed to be mapped into session tags. Issuer: [ %s ]; Subject: [ %s ]; SAN: [ %s ]",
                unmappedIn(ISSUER), unmappedIn(SUBJECT), unmappedIn(SAN));
    }

    private String unmappedIn(String field) {
        return String.join(", ", unmapped.getOrDefault(field, List.of()));
    }
}

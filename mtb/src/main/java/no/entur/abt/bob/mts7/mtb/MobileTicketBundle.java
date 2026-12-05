package no.entur.abt.bob.mts7.mtb;

/**
 * Mobile Ticket Bundle (MTB), as read from the card using the 'get (next) data' command, or as created by an issuer.
 * <p>
 * A header object that provides the required metadata for the signature SHALL be attached to the Ticket Bundle by CBOR encoding each of the objects separately,
 * joining them in a CBOR array. This CBOR array is then used as input to the signing function, adding the output of the signing function as the last element to
 * the CBOR array. This forms the Issuer Signed Ticket Bundle.
 * <p>
 * The signed elements are kept in their CBOR encoded form, as they are needed to verify the issuer signature, together with the length encoding of the array
 * (see {@linkplain #getSignedData()}).
 * <p>
 * The byte arrays are copied when given and when returned, so that the signed data, the signed elements and the decoded Issuer Signature Protected Header
 * cannot be changed apart.
 */

public class MobileTicketBundle {

	/**
	 * The major version (v) defined by MTS1
	 */

	public static final String MAJOR_VERSION = "1";

	private static final MobileTicketBundleWriter WRITER = new MobileTicketBundleWriter();

	private final String majorVersion;

	private final byte[][] signedElements;

	private final CborArrayLengthEncoding arrayLengthEncoding;

	private final byte[] signature;

	private final IssuerSignatureProtectedHeader issuerSignatureProtectedHeader;

	public MobileTicketBundle(String majorVersion, byte[][] signedElements, byte[] signature, IssuerSignatureProtectedHeader issuerSignatureProtectedHeader) {
		this(majorVersion, signedElements, signature, issuerSignatureProtectedHeader, null);
	}

	/**
	 * Constructor for a parsed bundle, which keeps the array length encoding of the Issuer Signed Ticket Bundle.
	 *
	 * @param majorVersion                   the major version (v), or null
	 * @param signedElements                 the CBOR encoded elements which are signed by the issuer
	 * @param signature                      the issuer signature over the signed data
	 * @param issuerSignatureProtectedHeader the decoded Issuer Signature Protected Header
	 * @param arrayLengthEncoding            the length encoding of the Issuer Signed Ticket Bundle array, or null for the shortest
	 */

	MobileTicketBundle(String majorVersion, byte[][] signedElements, byte[] signature, IssuerSignatureProtectedHeader issuerSignatureProtectedHeader,
			CborArrayLengthEncoding arrayLengthEncoding) {
		this.majorVersion = majorVersion;
		this.signedElements = copy(signedElements);
		if (arrayLengthEncoding == null && signedElements != null) {
			arrayLengthEncoding = CborArrayLengthEncoding.shortest(signedElements.length);
		}
		this.arrayLengthEncoding = arrayLengthEncoding;
		this.signature = copy(signature);
		this.issuerSignatureProtectedHeader = issuerSignatureProtectedHeader;
	}

	/**
	 * Create a Mobile Ticket Bundle with the current major version.
	 *
	 * @param signedElements                 the CBOR encoded elements which are signed by the issuer, starting with the Issuer Signature Protected Header
	 * @param signature                      the issuer signature over the signed elements
	 * @param issuerSignatureProtectedHeader the decoded Issuer Signature Protected Header
	 */

	public MobileTicketBundle(byte[][] signedElements, byte[] signature, IssuerSignatureProtectedHeader issuerSignatureProtectedHeader) {
		this(MAJOR_VERSION, signedElements, signature, issuerSignatureProtectedHeader);
	}

	/**
	 * @return the major version (v), or null if not present
	 */

	public String getMajorVersion() {
		return majorVersion;
	}

	/**
	 * @return the CBOR encoded elements which were signed by the issuer, i.e. all elements of the Issuer Signed Ticket Bundle except the signature
	 */

	public byte[][] getSignedElements() {
		return copy(signedElements);
	}

	/**
	 * @return the length encoding of the Issuer Signed Ticket Bundle array (which MTS1 calls its representation): as parsed, otherwise the shortest for the
	 *         signed elements
	 */

	public CborArrayLengthEncoding getArrayLengthEncoding() {
		return arrayLengthEncoding;
	}

	/**
	 * The input to the issuer signing function: the Issuer Signed Ticket Bundle without the signature, i.e. the signed elements as a CBOR array of byte
	 * strings, with the {@linkplain #getArrayLengthEncoding() array length encoding} of the bundle. MTS1 (section 2.3) requires the issuer to use the same
	 * representation when signing as when assembling the bundle.
	 *
	 * @return the CBOR encoded signed data
	 */

	public byte[] getSignedData() {
		return WRITER.writeSignedData(signedElements, arrayLengthEncoding);
	}

	/**
	 * @return the issuer signature, i.e. the last element of the Issuer Signed Ticket Bundle
	 */

	public byte[] getSignature() {
		return copy(signature);
	}

	/**
	 * @return the Issuer Signature Protected Header, or null if none of the signed elements is an Issuer Signature Protected Header
	 */

	public IssuerSignatureProtectedHeader getIssuerSignatureProtectedHeader() {
		return issuerSignatureProtectedHeader;
	}

	public boolean hasIssuerSignatureProtectedHeader() {
		return issuerSignatureProtectedHeader != null;
	}

	@Override
	public String toString() {
		String elementsString;
		if (signedElements == null) {
			elementsString = "null";
		} else {
			StringBuilder elements = new StringBuilder();
			elements.append('[');
			for (int i = 0; i < signedElements.length; i++) {
				if (i > 0) {
					elements.append(", ");
				}
				elements.append(toHexString(signedElements[i]));
			}
			elements.append(']');
			elementsString = elements.toString();
		}
		return "MobileTicketBundle [majorVersion=" + majorVersion + ", signedElements=" + elementsString + ", signature=" + toHexString(signature)
				+ ", issuerSignatureProtectedHeader=" + issuerSignatureProtectedHeader + "]";
	}

	private static byte[] copy(byte[] data) {
		return data == null ? null : data.clone();
	}

	private static byte[][] copy(byte[][] data) {
		if (data == null) {
			return null;
		}
		byte[][] copy = new byte[data.length][];
		for (int i = 0; i < data.length; i++) {
			copy[i] = copy(data[i]);
		}
		return copy;
	}

	private static String toHexString(byte[] data) {
		if (data == null) {
			return "null";
		}
		StringBuilder sb = new StringBuilder(data.length * 2);
		for (byte b : data) {
			sb.append(String.format("%02X", b));
		}
		return sb.toString();
	}

}

package no.entur.abt.bob.mts7.mtb;

import java.io.IOException;
import java.util.Arrays;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectReader;
import com.fasterxml.jackson.dataformat.cbor.databind.CBORMapper;

/**
 * Parse the CBOR encoded Mobile Ticket Bundle (the output of the 'get (next) data' command) into a {@linkplain MobileTicketBundle}.
 * <p>
 * Instances are thread safe, so a single instance can be shared by all threads. Instances are also cheap to create, as long as the CBOR mapper is shared.
 */

public class MobileTicketBundleParser {

	protected final CBORMapper cborMapper;

	protected final ObjectReader mobileTicketBundleReader;
	protected final ObjectReader majorVersionReader;
	protected final ObjectReader issuerSignedTicketBundleReader;
	protected final ObjectReader protectedHeaderReader;

	protected final MobileTicketBundleWriter writer = new MobileTicketBundleWriter();

	public MobileTicketBundleParser() {
		this(new CBORMapper());
	}

	public MobileTicketBundleParser(CBORMapper cborMapper) {
		this.cborMapper = cborMapper;

		// as trees, as binding to byte[] also accepts arrays of integers and base64 text
		this.mobileTicketBundleReader = cborMapper.readerFor(JsonNode.class).with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
		this.majorVersionReader = cborMapper.readerFor(String.class).with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
		this.issuerSignedTicketBundleReader = cborMapper.readerFor(JsonNode.class);
		this.protectedHeaderReader = cborMapper.readerFor(IssuerSignatureProtectedHeader.class).with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
	}

	public CBORMapper getCborMapper() {
		return cborMapper;
	}

	public MobileTicketBundle parse(byte[] content) throws IOException {
		if (content == null || content.length == 0) {
			throw new IOException("Expected Mobile Ticket Bundle");
		}
		JsonNode container = mobileTicketBundleReader.readValue(content);

		if (container == null || !container.isObject()) {
			// CBOR null or non-map
			throw new IOException("Expected Mobile Ticket Bundle");
		}
		JsonNode pNode = container.get("p");
		if (pNode == null || pNode.isNull()) {
			throw new IOException("Expected Issuer Signed Ticket Bundle (p)");
		}
		if (!pNode.isBinary()) {
			throw new IOException("Expected Issuer Signed Ticket Bundle (p) to be a byte string, not " + pNode.getNodeType());
		}
		byte[] p = pNode.binaryValue();

		String majorVersion = null;
		JsonNode vNode = container.get("v");
		if (vNode != null && !vNode.isNull()) {
			if (!vNode.isBinary()) {
				throw new IOException("Expected major version (v) to be a byte string, not " + vNode.getNodeType());
			}
			majorVersion = majorVersionReader.readValue(vNode.binaryValue());
		}

		byte[][] elements = readElements(p);

		// MTS1 section 2.3: the issuer signs the array in the same representation (length encoding) as it assembles it, which the first byte tells
		CborArrayLengthEncoding arrayLengthEncoding = CborArrayLengthEncoding.of(p[0]);
		if (arrayLengthEncoding == null) {
			throw new IOException("Expected an array as the Issuer Signed Ticket Bundle");
		}
		verifyReproducible(p, elements, arrayLengthEncoding);

		byte[][] signedElements = new byte[elements.length - 1][];
		System.arraycopy(elements, 0, signedElements, 0, signedElements.length);
		byte[] signature = elements[elements.length - 1];
		return new MobileTicketBundle(majorVersion, signedElements, signature, parseIssuerSignatureProtectedHeader(signedElements), arrayLengthEncoding);
	}

	/**
	 * Read the elements of the Issuer Signed Ticket Bundle, which MTS1 requires to be byte strings.
	 *
	 * @param p the encoded Issuer Signed Ticket Bundle
	 * @return the content of the byte strings
	 * @throws IOException if the bundle is not an array of at least two byte strings
	 */

	protected byte[][] readElements(byte[] p) throws IOException {
		JsonNode array = issuerSignedTicketBundleReader.readTree(p);
		if (array == null || !array.isArray()) {
			throw new IOException("Expected an array as the Issuer Signed Ticket Bundle");
		}
		if (array.size() < 2) {
			throw new IOException("Expected at least one signed element and the signature in the Issuer Signed Ticket Bundle");
		}
		byte[][] elements = new byte[array.size()][];
		for (int i = 0; i < elements.length; i++) {
			JsonNode element = array.get(i);
			if (!element.isBinary()) {
				throw new IOException("Expected byte strings in the Issuer Signed Ticket Bundle, not " + element.getNodeType());
			}
			elements[i] = element.binaryValue();
		}
		return elements;
	}

	/**
	 * Check that the Issuer Signed Ticket Bundle is encoded exactly as the writer encodes its elements with its length encoding. Jackson only gives the values
	 * of the elements, so this makes sure that the signed data (see {@linkplain MobileTicketBundle#getSignedData()}) is the data which the issuer signed.
	 *
	 * @param p                   the encoded Issuer Signed Ticket Bundle
	 * @param elements            the decoded elements
	 * @param arrayLengthEncoding the length encoding of the array
	 * @throws UnsupportedElementEncodingException if the elements are encoded in another way
	 * @throws IOException                         if there is data after the array
	 */

	protected void verifyReproducible(byte[] p, byte[][] elements, CborArrayLengthEncoding arrayLengthEncoding) throws IOException {
		byte[] reproduced = writer.writeArray(elements, arrayLengthEncoding);
		if (p.length < reproduced.length || !Arrays.equals(reproduced, Arrays.copyOf(p, reproduced.length))) {
			throw new UnsupportedElementEncodingException(
					"The elements of the Issuer Signed Ticket Bundle are not encoded in the shortest form, so the data which the issuer signed is not known");
		}
		if (p.length > reproduced.length) {
			// not signed by the issuer, and not part of the bundle
			throw new IOException("Unexpected data after the Issuer Signed Ticket Bundle");
		}
	}

	/**
	 * Find the Issuer Signature Protected Header among the signed elements.
	 *
	 * @param signedElements CBOR encoded elements
	 * @return the first element which is an Issuer Signature Protected Header (with an issuer id and a key id), or null if none
	 * @throws IOException if an element could not be parsed
	 */

	protected IssuerSignatureProtectedHeader parseIssuerSignatureProtectedHeader(byte[][] signedElements) throws IOException {
		for (byte[] element : signedElements) {
			IssuerSignatureProtectedHeader header = protectedHeaderReader.readValue(element);
			if (header == null) {
				// the element is CBOR null
				continue;
			}

			// To be able to distinguish between the Issuer Signature and the Device Signature (see section 2.5) header, the Issuer Signature Protected
			// Header MUST NOT contain a did parameter.
			if (header.isDeviceSignatureProtectedHeader()) {
				continue;
			}

			// an empty value is as good as none
			if (isEmpty(header.getKid()) || isEmpty(header.getIid())) {
				continue;
			}

			return header;
		}
		return null;
	}

	private static boolean isEmpty(String value) {
		return value == null || value.isEmpty();
	}

}

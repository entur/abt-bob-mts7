package no.entur.abt.bob.mts7.core;

import java.util.Arrays;

import no.entur.abt.bob.mts7.emulator.CommandApduBuilder;
import no.entur.abt.bob.mts7.emulator.StatusWords;
import no.entur.abt.bob.mts7.utils.ByteArrayHexStringConverter;

/**
 * What the tests of {@linkplain Mts7ApduPayloadsFactory} have in common: the commands of a reader, the responses of a card which was recorded, the same
 * responses in parts, and what the factory makes of them.
 */

public abstract class AbstractMts7ApduPayloadsFactoryTest {

	// what a reader selects: the 6 bytes of the RID and the application (MTS7 section 4.1.1)
	protected static final byte[] SELECTED_APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A00000078101");

	// the whole application identifier of the recorded card
	protected static final byte[] APPLICATION_IDENTIFIER = ByteArrayHexStringConverter.hexStringToByteArray("A0000007810101000A0000175F96B61D");

	protected static final byte[] CHALLENGE = new byte[32];

	// select application without Le, as in MTS7 appendix A
	protected static final byte[] SELECT_BOB_COMMAND = CommandApduBuilder.select(SELECTED_APPLICATION_IDENTIFIER).build();

	protected static final byte[] GET_APPLICATION_RELATED_DATA_COMMAND = CommandApduBuilder.getData(0x6E)
			.withLe(0x00)
			.build();

	protected static final byte[] GET_DATA_COMMAND = CommandApduBuilder.getData(0x7F21)
			.withExtendedLength()
			.withLe(0x0000)
			.build();

	protected static final byte[] GET_NEXT_DATA_COMMAND = CommandApduBuilder.getNextData(0x7F21)
			.withExtendedLength()
			.withLe(0x0000)
			.build();

	protected static final byte[] GET_RESPONSE_COMMAND = CommandApduBuilder.getResponse()
			.withExtendedLength()
			.withLe(0x0000)
			.build();

	protected static final byte[] GET_RESPONSE_SHORT_COMMAND = CommandApduBuilder.getResponse()
			.withLe(0x00)
			.build();

	// internal authenticate command with an all-zeroes challenge
	protected static final byte[] INTERNAL_AUTHENTICATE_COMMAND = CommandApduBuilder.internalAuthenticate(CHALLENGE)
			.withLe(0x00)
			.build();

	// the responses of the recorded card, of which the signature is of the all-zeroes challenge
	protected static final byte[] SELECT_APPLICATION_RESPONSE = ByteArrayHexStringConverter
			.hexStringToByteArray("64296E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");

	protected static final byte[] GET_DATA_RESPONSE = ByteArrayHexStringConverter.hexStringToByteArray(
			"A26176426131617058F88358B1A663616C6765455332353663696964623130636B69646B31303A3230323330323133636D69766136636E6266703230323330363136543131303233365A6374706BA4636B74796245436363727665502D3235366178782B67524531454B772D63475F37415543306835372D54355759416E51634457597275374A776D4C476756666F6179782B706B516B6A56636832543264615F582D4B5368735141515A306A47485A483179775A47546456646236645141A05840A5D45B265A806B649F19432F05F91FAB5854AEAFCFC1B75A63072B88F2EB35BA5A7A3B53B5FC71A3C3DCC7727E9C8C9845F7DEF2756179D54D111E46E58C46039000");

	protected static final byte[] SIGNATURE_RESPONSE = ByteArrayHexStringConverter.hexStringToByteArray(
			"DCC5F055C2B689A3D5FBAE8ABB9892FF6B0228D05AAA69BBA435324F1E9A6D900C2B6F8DC7D43DD2D9DF47847C7ADF786E99474102E2EA1E19EDF0177221FE349000");

	// the application-related data of the recorded card, as it returns it to GET DATA when it does not return it to select application
	protected static final byte[] APPLICATION_RELATED_DATA_RESPONSE = ByteArrayHexStringConverter
			.hexStringToByteArray("6E274F10A0000007810101000A0000175F96B61D7A0593030000248A01007F660802020105020201029000");

	// the data of the responses, without the status word
	protected static final byte[] SELECT_APPLICATION_OUTPUT = Arrays.copyOf(SELECT_APPLICATION_RESPONSE, SELECT_APPLICATION_RESPONSE.length - 2);

	protected static final byte[] MOBILE_TICKET_BUNDLE = Arrays.copyOf(GET_DATA_RESPONSE, GET_DATA_RESPONSE.length - 2);

	protected static final byte[] SIGNATURE = Arrays.copyOf(SIGNATURE_RESPONSE, SIGNATURE_RESPONSE.length - 2);

	protected static final byte[] APPLICATION_RELATED_DATA = Arrays.copyOf(APPLICATION_RELATED_DATA_RESPONSE, APPLICATION_RELATED_DATA_RESPONSE.length - 2);

	// the select application response in two parts: the first 16 bytes and how many more there are (61xx), and the rest
	protected static final byte[] SELECT_APPLICATION_RESPONSE_FIRST_PART = StatusWords.append(Arrays.copyOf(SELECT_APPLICATION_OUTPUT, 16),
			StatusWords.more(SELECT_APPLICATION_OUTPUT.length - 16));

	protected static final byte[] SELECT_APPLICATION_RESPONSE_SECOND_PART = Arrays.copyOfRange(SELECT_APPLICATION_RESPONSE, 16, SELECT_APPLICATION_RESPONSE.length);

	// the MTB in two halves: the first says that there is more, without saying how much (61 00)
	protected static final byte[] GET_DATA_RESPONSE_FIRST_PART = StatusWords.append(Arrays.copyOf(MOBILE_TICKET_BUNDLE, MOBILE_TICKET_BUNDLE.length / 2),
			StatusWords.more(0));

	protected static final byte[] GET_DATA_RESPONSE_SECOND_PART = StatusWords
			.success(Arrays.copyOfRange(MOBILE_TICKET_BUNDLE, MOBILE_TICKET_BUNDLE.length / 2, MOBILE_TICKET_BUNDLE.length));

	// the signature in two parts: the first 32 bytes and how many more there are (61xx), and the rest
	protected static final byte[] SIGNATURE_RESPONSE_FIRST_PART = StatusWords.append(Arrays.copyOf(SIGNATURE, 32), StatusWords.more(SIGNATURE.length - 32));

	protected static final byte[] SIGNATURE_RESPONSE_SECOND_PART = Arrays.copyOfRange(SIGNATURE_RESPONSE, 32, SIGNATURE_RESPONSE.length);

	// security status not satisfied
	protected static final byte[] NOT_SATISFIED = { (byte) 0x69, (byte) 0x85 };

	protected static final byte[] FILE_NOT_FOUND = { (byte) 0x6A, (byte) 0x82 };

	protected static final byte[] REFERENCED_DATA_NOT_FOUND = { (byte) 0x6A, (byte) 0x88 };

	protected final Mts7ApduPayloadsFactory factory = new Mts7ApduPayloadsFactory();

	// what the factory makes of the exchanges of the recorded card, whether its responses come in parts or its commands are sent again
	protected final Mts7ApduPayloads expectedPayloads = new Mts7ApduPayloads();

	protected AbstractMts7ApduPayloadsFactoryTest() {
		expectedPayloads.setSelectApplicationOutput(SELECT_APPLICATION_OUTPUT);
		expectedPayloads.setGetDataOutput(MOBILE_TICKET_BUNDLE);
		expectedPayloads.setInternalAuthenticateInput(CHALLENGE);
		expectedPayloads.setInternalAuthenticateOutput(SIGNATURE);
	}
}

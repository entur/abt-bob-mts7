package no.entur.abt.bob.mts7.test.record.bob;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

import no.entur.abt.bob.mts7.api.util.ByteArrayHexStringConverter;
import no.entur.abt.bob.mts7.test.record.CardInvocation;
import no.entur.abt.bob.mts7.test.record.TransceiveInvocation;

public class Mts7CardRecordingAnalyzerTest {

	private static final String SELECT = "00A4040006A00000078101";
	private static final String GET_DATA = "00CA7F21000000";
	private static final String GET_NEXT_DATA = "00CC7F21000000";
	private static final String GET_RESPONSE = "00C00000000000";
	private static final String INTERNAL_AUTHENTICATE = "0088000020" + "0000000000000000000000000000000000000000000000000000000000000000" + "00";

	private static class Events implements Mts7CardRecordingAnalyzer.Listener {

		private final List<String> events = new ArrayList<>();
		private byte[] applicationRelatedDataResponse;

		@Override
		public void onSelectApplicationCommand(byte[] commandApdu) throws IOException {
			events.add("select command");
		}

		@Override
		public void onSelectApplicationResponse(byte[] responseApdu) throws IOException {
			events.add("select response");
		}

		@Override
		public void onGetApplicationRelatedDataCommand(byte[] commandApdu) throws IOException {
			events.add("get application-related data command");
		}

		@Override
		public void onGetApplicationRelatedDataResponse(byte[] responseApdu) throws IOException {
			events.add("get application-related data response");
			applicationRelatedDataResponse = responseApdu;
		}

		@Override
		public void onGetNextDataCommand(byte[] commandApdu) throws IOException {
			events.add("get data command");
		}

		@Override
		public void onGetNextDataResponse(byte[] responseApdu) throws IOException {
			events.add("get data response");
		}

		@Override
		public void onInternalAuthenticateCommand(byte[] commandApdu) throws IOException {
			events.add("authenticate command");
		}

		@Override
		public void onInternalAuthenticateResponse(byte[] responseApdu) throws IOException {
			events.add("authenticate response");
		}
	}

	private static CardInvocation invocation(String command, String response) {
		TransceiveInvocation invocation = new TransceiveInvocation();
		invocation.setCommand(ByteArrayHexStringConverter.hexStringToByteArray(command));
		invocation.setResponse(ByteArrayHexStringConverter.hexStringToByteArray(response));
		return invocation;
	}

	@Test
	public void testGetApplicationRelatedDataIsAKnownCommand() {
		Mts7CardCommandType type = Mts7CardCommandType.parseCommandApdu(ByteArrayHexStringConverter.hexStringToByteArray("00CA006E00"));

		assertEquals(Mts7CardCommandType.GET_APPLICATION_RELATED_DATA, type);
	}

	@Test
	public void testGetApplicationRelatedDataWithExtendedLengthIsAKnownCommand() {
		Mts7CardCommandType type = Mts7CardCommandType.parseCommandApdu(ByteArrayHexStringConverter.hexStringToByteArray("00CA006E000000"));

		assertEquals(Mts7CardCommandType.GET_APPLICATION_RELATED_DATA, type);
	}

	@Test
	public void testEventsOfGetApplicationRelatedData() throws Exception {
		Events events = new Events();
		Mts7CardRecordingAnalyzer analyzer = new Mts7CardRecordingAnalyzer(events);
		List<CardInvocation> invocations = new ArrayList<>();
		invocations.add(invocation(SELECT, "9000"));
		invocations.add(invocation("00CA006E00", "6E009000"));

		analyzer.process(invocations);

		assertEquals(Arrays.asList("select command", "select response", "get application-related data command", "get application-related data response"),
				events.events);
	}

	@Test
	public void testGetApplicationRelatedDataResponseInParts() throws Exception {
		Events events = new Events();
		Mts7CardRecordingAnalyzer analyzer = new Mts7CardRecordingAnalyzer(events);
		List<CardInvocation> invocations = new ArrayList<>();
		invocations.add(invocation(SELECT, "9000"));
		invocations.add(invocation("00CA006E00", "6E044F02" + "6102"));
		invocations.add(invocation(GET_RESPONSE, "A0" + "6101"));
		invocations.add(invocation(GET_RESPONSE, "00" + "9000"));

		analyzer.process(invocations);

		// one event, with the whole response, when the last part has come
		assertEquals(Arrays.asList("select command", "select response", "get application-related data command", "get application-related data response"),
				events.events);
		assertArrayEquals(ByteArrayHexStringConverter.hexStringToByteArray("6E044F02A0009000"), events.applicationRelatedDataResponse);
	}

	@Test
	public void testResponseInPartsWhichIsNotAskedForTheRestOf() throws Exception {
		// the reader sends another command instead of get response: the parts so far are not a response
		Events events = new Events();
		Mts7CardRecordingAnalyzer analyzer = new Mts7CardRecordingAnalyzer(events);
		List<CardInvocation> invocations = new ArrayList<>();
		invocations.add(invocation(SELECT, "9000"));
		invocations.add(invocation("00CA006E00", "6E044F02" + "6102"));
		invocations.add(invocation("00CA006E00", "6E009000"));

		analyzer.process(invocations);

		assertEquals(Arrays.asList("select command", "select response", "get application-related data command", "get application-related data command",
				"get application-related data response"), events.events);
		assertArrayEquals(ByteArrayHexStringConverter.hexStringToByteArray("6E009000"), events.applicationRelatedDataResponse);
	}

	@Test
	public void testGetResponseWhichIsNotTheRestOfAnything() throws Exception {
		Events events = new Events();
		Mts7CardRecordingAnalyzer analyzer = new Mts7CardRecordingAnalyzer(events);
		List<CardInvocation> invocations = new ArrayList<>();
		invocations.add(invocation(SELECT, "9000"));
		invocations.add(invocation(GET_RESPONSE, "6F00"));

		analyzer.process(invocations);

		assertEquals(Arrays.asList("select command", "select response"), events.events);
	}

	@Test
	public void testGetResponseIsAKnownCommand() {
		Mts7CardCommandType type = Mts7CardCommandType.parseCommandApdu(ByteArrayHexStringConverter.hexStringToByteArray(GET_RESPONSE));

		assertNotNull(type);
		assertEquals("Get response", type.getName());
	}

	@Test
	public void testTruncatedGetResponseCommandIsUnknown() {
		assertNull(Mts7CardCommandType.parseCommandApdu(ByteArrayHexStringConverter.hexStringToByteArray("00C0")));
	}

	@Test
	public void testResponseToGetResponseCommand() throws Exception {
		Events events = new Events();

		new Mts7CardRecordingAnalyzer(events).process(java.util.Arrays.asList(invocation(SELECT, "6F009000"), invocation(GET_NEXT_DATA, "0102036100"),
				invocation(GET_RESPONSE, "0405069000"), invocation(INTERNAL_AUTHENTICATE, "0102039000")));

		// get response is part of the response to get next data, and has no event of its own
		assertEquals(java.util.Arrays.asList("select command", "select response", "get data command", "get data response", "authenticate command",
				"authenticate response"), events.events);
	}

	@Test
	public void testResponseToGetDataCommand() throws Exception {
		Events events = new Events();

		new Mts7CardRecordingAnalyzer(events).process(java.util.Arrays.asList(invocation(GET_DATA, "0102039000")));

		assertEquals(java.util.Arrays.asList("get data command", "get data response"), events.events);
	}

	@Test
	public void testUnknownCommand() {
		Mts7CardRecordingAnalyzer analyzer = new Mts7CardRecordingAnalyzer(new Events());

		assertThrows(IllegalStateException.class, () -> analyzer.processCommand(ByteArrayHexStringConverter.hexStringToByteArray("00B0000000")));
	}

}

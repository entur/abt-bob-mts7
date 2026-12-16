package no.entur.abt.bob.mts7.emulator.select;

import java.util.function.Supplier;

import no.entur.abt.bob.mts7.emulator.SelectApplication;
import no.entur.abt.bob.mts7.emulator.EmulatedMts7CardResources;

/**
 * Chooses what an emulated card does when the application is selected, among the implementations of {@linkplain SelectApplication}: what a valid card does, or a sabotage. The last choice
 * counts. By default it returns the File Management Data.
 * <p>
 * The handler is created by {@linkplain #build()}, from the resources of the card, and whatever goes wrong in creating it is thrown there.
 */

public class SelectApplicationBuilder {

	private final EmulatedMts7CardResources resources;

	// creates the handler which was chosen last
	private Supplier<SelectApplication> choice;
	// the maximum number of bytes of data in each response, or null for the response as it is
	private Integer partLength;

	public SelectApplicationBuilder(EmulatedMts7CardResources resources) {
		this.resources = resources;
		// by default, what a valid card does
		this.choice = () -> new FileManagementDataSelectApplication(resources);
	}

	/**
	 * Valid: the card returns the File Management Data, with its application-related data.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder fileManagementData() {
		this.choice = () -> new FileManagementDataSelectApplication(resources);
		return this;
	}

	/**
	 * Valid: the card returns nothing but that the application was selected, so that the reader must ask for the application-related data.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder empty() {
		this.choice = () -> new EmptySelectApplication();
		return this;
	}

	/**
	 * Sabotage: the card returns a response which is not well-formed.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder malformed() {
		this.choice = () -> new MalformedSelectApplication();
		return this;
	}

	/**
	 * Sabotage: the card returns application-related data without an application identifier.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder withoutApplicationIdentifier() {
		this.choice = () -> new WithoutApplicationIdentifierSelectApplication();
		return this;
	}

	/**
	 * Sabotage: the card returns a part of its response and says that there is more, but never returns the rest.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder incomplete() {
		this.choice = () -> new IncompleteSelectApplication();
		return this;
	}

	/**
	 * Sabotage: the card asks for another Le, and then rejects that length.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder wrongLe() {
		this.choice = () -> new WrongLeSelectApplication();
		return this;
	}

	/**
	 * Sabotage: the card answers with nothing but that there is more, for as long as the reader asks.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder endless() {
		return endless(0);
	}

	/**
	 * Sabotage: the card answers with some data and that there is more, for as long as the reader asks.
	 *
	 * @param dataLength the number of bytes of data which the card returns each time
	 * @return this builder
	 */

	public SelectApplicationBuilder endless(int dataLength) {
		this.choice = () -> new EndlessSelectApplication(dataLength);
		return this;
	}

	/**
	 * Sabotage: the card does not respond.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder lost() {
		this.choice = () -> new LostSelectApplication();
		return this;
	}

	/**
	 * Sabotage: the card answers with a status word, and nothing else, every time.
	 *
	 * @param statusWord the status word, for example 0x6A88 (referenced data not found)
	 * @return this builder
	 */

	public SelectApplicationBuilder statusWord(int statusWord) {
		this.choice = () -> new StatusWordSelectApplication(statusWord);
		return this;
	}

	/**
	 * The card answers with a response which is given, every time: whatever the other choices do not have.
	 *
	 * @param response the response APDU, with its status word
	 * @return this builder
	 */

	public SelectApplicationBuilder response(byte[] response) {
		this.choice = () -> new FixedSelectApplication(response);
		return this;
	}

	/**
	 * Sabotage: the card answers with a single byte, which is too short to be a status word.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder withoutStatusWord() {
		this.choice = () -> new WithoutStatusWordSelectApplication();
		return this;
	}

	/**
	 * Valid: the card returns its response in parts, using response chaining (61xx and GET RESPONSE). This adds to the choice, whether it is made before or
	 * after.
	 *
	 * @param partLength the maximum number of bytes of data in each response
	 * @return this builder
	 */

	public SelectApplicationBuilder inParts(int partLength) {
		this.partLength = partLength;
		return this;
	}

	/**
	 * A handler of your own.
	 *
	 * @param handler the handler, which is for one card
	 * @return this builder
	 */

	public SelectApplicationBuilder handler(SelectApplication handler) {
		this.choice = () -> handler;
		return this;
	}

	/**
	 * @return a new handler, as it was chosen
	 */

	public SelectApplication build() {
		SelectApplication chosen = choice.get();
		if (partLength != null) {
			chosen = new InPartsSelectApplication(chosen, partLength, resources.isLeAssumed());
		}
		return chosen;
	}
}

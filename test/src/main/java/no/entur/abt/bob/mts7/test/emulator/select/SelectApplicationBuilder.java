package no.entur.abt.bob.mts7.test.emulator.select;

import java.util.function.Supplier;

import no.entur.abt.bob.mts7.test.emulator.SelectApplication;
import no.entur.abt.bob.mts7.test.emulator.Mts7CardResources;

/**
 * Chooses what an emulated card does when the application is selected, among the implementations of {@linkplain SelectApplication}: what a valid card does, or a sabotage. The last choice
 * counts. By default it returns the File Management Data.
 * <p>
 * The handler is created when the card is built, from the resources of the card, so that each card gets a handler of its own.
 */

public class SelectApplicationBuilder {

	private final Mts7CardResources resources;

	private Supplier<SelectApplication> handler;

	public SelectApplicationBuilder(Mts7CardResources resources) {
		this.resources = resources;
		this.handler = () -> new FileManagementDataSelectApplication(resources);
	}

	/**
	 * Valid: the card returns the File Management Data, with its application-related data.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder fileManagementData() {
		this.handler = () -> new FileManagementDataSelectApplication(resources);
		return this;
	}

	/**
	 * Valid: the card returns nothing but that the application was selected, so that the reader must ask for the application-related data.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder empty() {
		this.handler = () -> new EmptySelectApplication();
		return this;
	}

	/**
	 * Sabotage: the card returns a response of its own, for example one which is not well-formed.
	 *
	 * @param response the response APDU
	 * @return this builder
	 */

	public SelectApplicationBuilder malformed(byte[] response) {
		this.handler = () -> new MalformedSelectApplication(response);
		return this;
	}

	/**
	 * Sabotage: the card returns application-related data without an application identifier.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder withoutApplicationIdentifier() {
		this.handler = () -> new WithoutApplicationIdentifierSelectApplication();
		return this;
	}

	/**
	 * Sabotage: the card returns a part of its response and says that there is more, but never returns the rest.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder incomplete() {
		this.handler = () -> new IncompleteSelectApplication();
		return this;
	}

	/**
	 * Sabotage: the card asks for another Le, and then rejects that length.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder wrongLe() {
		this.handler = () -> new WrongLeSelectApplication();
		return this;
	}

	/**
	 * Sabotage: the card answers with nothing but that there is more, for as long as the reader asks.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder endless() {
		this.handler = () -> new EndlessSelectApplication();
		return this;
	}

	/**
	 * Sabotage: the card does not respond.
	 *
	 * @return this builder
	 */

	public SelectApplicationBuilder lost() {
		this.handler = () -> new LostSelectApplication();
		return this;
	}

	/**
	 * A handler of your own.
	 *
	 * @param handler the handler, which is for one card
	 * @return this builder
	 */

	public SelectApplicationBuilder handler(SelectApplication handler) {
		this.handler = () -> handler;
		return this;
	}

	public SelectApplication build() {
		return handler.get();
	}
}

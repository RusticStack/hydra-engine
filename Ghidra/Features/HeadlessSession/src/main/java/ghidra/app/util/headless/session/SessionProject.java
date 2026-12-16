/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.headless.session;

import java.io.IOException;

import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.data.DefaultProjectData;
import ghidra.framework.main.AppInfo;
import ghidra.framework.model.ProjectData;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.model.ToolChest;
import ghidra.framework.project.DefaultProject;
import ghidra.framework.project.DefaultProjectManager;
import ghidra.framework.store.LockException;
import ghidra.util.NotOwnerException;
import ghidra.util.exception.NotFoundException;

/**
 * The project a session works in, opened one of two ways.
 * <ul>
 * <li><b>Read-only</b> (the default): the project data is opened the way the window's
 * <i>File &gt; View Project</i> opens it ({@code new DefaultProjectData(locator, false, false)}):
 * no project lock is taken and no file in the project is written, so any number of sessions, and a
 * Ghidra window, can read the same project at once. {@code analyzeHeadless} cannot do this: it
 * always opens the project writable and locked, even with {@code -readOnly}.</li>
 * <li><b>Writable</b>: the project is opened as the window's <i>File &gt; Open Project</i> does,
 * which takes the project's lock. Only one process can hold it.</li>
 * </ul>
 */
final class SessionProject extends DefaultProject {

	private final boolean writable;
	/**
	 * Set by {@link #markDisposableFork()} (a fork whose sidecar says it is disposable): its close
	 * leaves the storage index as it is when no journal entry is pending, so {@code close_project}
	 * does not rewrite it (see {@link DefaultProjectData#skipIndexFlushOnClose()}).
	 */
	private volatile boolean disposableFork;

	private SessionProject(Manager manager, ProjectLocator locator)
			throws IOException, NotFoundException, NotOwnerException, LockException {
		super(manager, locator, false);
		this.writable = true;
		AppInfo.setActiveProject(this);
	}

	private SessionProject(Manager manager, DefaultProjectData data) {
		super(manager, data);
		this.writable = false;
		AppInfo.setActiveProject(this);
	}

	static SessionProject open(ProjectLocator locator, boolean writable)
			throws IOException, NotFoundException, NotOwnerException, LockException {
		Manager manager = new Manager();
		if (writable) {
			return new SessionProject(manager, locator);
		}
		return new SessionProject(manager, new DefaultProjectData(locator, false, false));
	}

	/**
	 * Creates the new, empty, non-shared project {@code locator} on disk and closes it again: the
	 * project is never registered, never made the active project and keeps no lock (the base
	 * class's create path, through this class's {@link Manager}).
	 */
	static void create(ProjectLocator locator) throws IOException, LockException {
		new Created(new Manager(), locator).close();
	}

	/** A project in the making: the base class's create constructor, nothing more. */
	private static final class Created extends DefaultProject {
		Created(Manager manager, ProjectLocator locator) throws IOException, LockException {
			super(manager, locator, (RepositoryAdapter) null);
		}
	}

	boolean isWritable() {
		return writable;
	}

	/** Marks this view's project a disposable fork, before it is closed. */
	void markDisposableFork() {
		disposableFork = true;
	}

	/**
	 * A disposable fork's close does not rewrite a storage index that is already current: the fork
	 * is discarded, and a reopen replays and compacts the journal. Any other project is closed
	 * exactly as before.
	 */
	@Override
	public void close() {
		if (disposableFork) {
			ProjectData data = getProjectData();
			if (data instanceof DefaultProjectData dpd) {
				dpd.skipIndexFlushOnClose();
			}
		}
		super.close();
	}

	/**
	 * Like the headless analyzer's project manager: never touches the user's GUI preferences
	 * (last opened project, recent projects), and builds the user's tool chest only when something
	 * asks for it (see {@link LazyToolChest}): a headless session has no tools, so the parse of
	 * every {@code .tool} file the base constructor did on each project open is not done at all.
	 * This also defers the base class's seeding of the default tools into an empty user tools
	 * folder: a session no longer writes those {@code .tool} files on open (which parallel
	 * sessions used to race on); the folder is seeded on the chest's first use instead, and the
	 * GUI's project manager still seeds it as before.
	 */
	static final class Manager extends DefaultProjectManager {
		@Override
		protected ToolChest createUserToolChest() {
			return new LazyToolChest(this::loadUserToolChest);
		}

		/** The tool chest exactly as {@link DefaultProjectManager} builds it. */
		private ToolChest loadUserToolChest() {
			return super.createUserToolChest();
		}

		@Override
		public void setLastOpenedProject(ProjectLocator projectLocator) {
			// a session must not change what the window reopens
		}

		@Override
		public ProjectLocator getLastOpenedProject() {
			return null;
		}

		@Override
		protected void updatePreferences() {
			// nothing to save
		}
	}
}

package com.ironsuite.extensions;

/**
 * Test fixture used to prove that merely <em>inspecting</em> an untrusted JAR never
 * runs any of its code.
 * <p>
 * Its static initialiser sets {@link #CLASS_INITIALIZED_PROPERTY}. If the loader
 * ever resolves this class with initialisation enabled -- or instantiates it before
 * the trust policy approves the JAR -- the property appears and the test fails.
 * <p>
 * Nothing else in the test suite may touch this class in a way that initialises it
 * (constant field reads and {@code .class} literals are safe; construction is not),
 * which is why it is kept separate from {@link ApprovedTestExtension}.
 */
public class RejectedTestExtension implements ExtensionAPI, ExtensionAPI.ExtensionInfo {

    public static final String CLASS_INITIALIZED_PROPERTY =
            "ironsuite.test.rejectedExtension.classInitialized";

    static {
        System.setProperty(CLASS_INITIALIZED_PROPERTY, "true");
    }

    @Override
    public void initialize(ExtensionContext context) {
        // Should never be reached in tests.
    }

    @Override
    public void shutdown() {
        // Should never be reached in tests.
    }

    @Override
    public ExtensionInfo getInfo() {
        return this;
    }

    @Override
    public String getName() {
        return "Rejected Test Extension";
    }

    @Override
    public String getAuthor() {
        return "IronSuite Tests";
    }

    @Override
    public String getVersion() {
        return "0.0.1";
    }

    @Override
    public String getDescription() {
        return "Fixture that must never be executed.";
    }
}

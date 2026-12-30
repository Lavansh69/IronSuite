package com.ironsuite.extensions;

/**
 * Test fixture: a well-behaved extension used to verify that an <em>approved</em>
 * JAR is actually loaded, instantiated and reported correctly.
 * <p>
 * The class records the fact that its static initialiser ran by setting a system
 * property. {@link #CLASS_INITIALIZED_PROPERTY} is a compile-time constant, so a
 * test can reference it without triggering class initialisation.
 * <p>
 * It implements {@link ExtensionAPI.ExtensionInfo} itself so the fixture compiles
 * to a single class file, which keeps the generated test JAR simple.
 */
public class ApprovedTestExtension implements ExtensionAPI, ExtensionAPI.ExtensionInfo {

    public static final String CLASS_INITIALIZED_PROPERTY =
            "ironsuite.test.approvedExtension.classInitialized";
    public static final String INITIALIZE_CALLED_PROPERTY =
            "ironsuite.test.approvedExtension.initializeCalled";
    public static final String SHUTDOWN_CALLED_PROPERTY =
            "ironsuite.test.approvedExtension.shutdownCalled";

    static {
        System.setProperty(CLASS_INITIALIZED_PROPERTY, "true");
    }

    @Override
    public void initialize(ExtensionContext context) {
        System.setProperty(INITIALIZE_CALLED_PROPERTY, "true");
    }

    @Override
    public void shutdown() {
        System.setProperty(SHUTDOWN_CALLED_PROPERTY, "true");
    }

    @Override
    public ExtensionInfo getInfo() {
        return this;
    }

    @Override
    public String getName() {
        return "Approved Test Extension";
    }

    @Override
    public String getAuthor() {
        return "IronSuite Tests";
    }

    @Override
    public String getVersion() {
        return "1.2.3";
    }

    @Override
    public String getDescription() {
        return "Fixture used by ExtensionLoaderTest.";
    }
}

import java.nio.file.*;
import org.jetbrains.jps.model.java.JpsJavaSdkType;
import org.jetbrains.jps.model.library.JpsOrderRootType;
import org.jetbrains.jps.model.serialization.JpsSerializationManager;

public class CheckSdk {
    public static void main(String[] args) throws Exception {
        var model = JpsSerializationManager.getInstance().loadModel(args[0], args[1], false);
        var module = model.getProject().getModules().getFirst();
        var sdk = module.getSdk(JpsJavaSdkType.INSTANCE);
        if (sdk == null || !Files.isSameFile(Path.of(sdk.getHomePath()), Path.of(args[2])))
            throw new IllegalStateException("Нет наследуемого SDK проекта");
        var classes = sdk.getParent().getRootUrls(JpsOrderRootType.COMPILED);
        var sources = sdk.getParent().getRootUrls(JpsOrderRootType.SOURCES);
        String home = sdk.getHomePath();
        if (!classes.contains("jrt://" + home + "!/java.base")
                || !sources.contains("jar://" + home + "/lib/src.zip!/java.base"))
            throw new IllegalStateException("В модели JPS нет корней java.base");
        System.out.printf("JPS %s, модулей %d, корней исходников %d%n",
                sdk.getVersionString(), classes.size(), sources.size());
    }
}

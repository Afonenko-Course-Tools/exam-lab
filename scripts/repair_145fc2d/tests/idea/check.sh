#!/usr/bin/env bash
# Путь к распакованному комплекту, локальный JDK 25 и каталог IDEA 2025.2.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
jdk=$2
idea=$3
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
pwsh -NoProfile -File "$here/../windows/installation/idea-sdk.ps1" "$1" "$jdk" "$tmp"
mkdir -p "$tmp/project/.idea"
cd "$tmp/project"
cat > .idea/misc.xml <<'XML'
<project version="4"><component name="ProjectRootManager" version="2" languageLevel="JDK_25" project-jdk-name="temurin-25" project-jdk-type="JavaSDK"/></project>
XML
cat > .idea/modules.xml <<'XML'
<project version="4"><component name="ProjectModuleManager"><modules><module fileurl="file://$PROJECT_DIR$/exam.iml" filepath="$PROJECT_DIR$/exam.iml"/></modules></component></project>
XML
cat > exam.iml <<'XML'
<module type="JAVA_MODULE" version="4"><component name="NewModuleRootManager" inherit-compiler-output="true"><content url="file://$MODULE_DIR$"/><orderEntry type="inheritedJdk"/><orderEntry type="sourceFolder" forTests="false"/></component></module>
XML
cp="$idea/lib/*:$idea/plugins/java/lib/*:$tmp"
"$jdk/bin/javac" -proc:none -cp "$cp" -d "$tmp" "$here/CheckSdk.java"
for user in first first second; do
    "$jdk/bin/java" -Duser.home="$tmp/$user" -Didea.home.path="$idea" -cp "$cp" CheckSdk "$PWD" "$tmp/$user/config/options" "$jdk"
done
echo 'void main() { String s = "compact"; IO.println(s); }' > Compact.java
echo 'class Regular { public static void main(String[] a) { System.out.println("regular"); } }' > Regular.java
"$jdk/bin/javac" Compact.java Regular.java
test "$("$jdk/bin/java" Compact)" = compact
test "$("$jdk/bin/java" Regular)" = regular
echo 'PASS Обе программы скомпилированы и выполнены'

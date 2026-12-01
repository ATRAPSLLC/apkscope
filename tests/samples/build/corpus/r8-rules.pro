# Keep the public surface of Basics and Handles; let R8 shrink, inline and
# rename everything else, so the R8 fixtures carry obfuscated names.
-keep public class org.dexscope.corpus.Basics { public *; }
-keep public class org.dexscope.corpus.Handles { public *; }
-keepclassmembers class org.dexscope.corpus.Shapes { public *; }
-keepattributes Signature,InnerClasses,EnclosingMethod,*Annotation*,MethodParameters,Exceptions
-dontwarn **

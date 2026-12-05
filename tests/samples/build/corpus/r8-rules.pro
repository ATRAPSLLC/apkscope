# Keep the public surface of Basics, Handles and Ops; let R8 shrink, inline and
# rename everything else, so the R8 fixtures carry obfuscated names.
-keep public class org.dexscope.corpus.Basics { public *; }
-keep public class org.dexscope.corpus.Handles { public *; }
-keep public class org.dexscope.corpus.Ops { public *; }
-keep public class org.dexscope.corpus.Ops$* { public *; }
-keepclassmembers class org.dexscope.corpus.Shapes { public *; }
-keepattributes Signature,InnerClasses,EnclosingMethod,*Annotation*,MethodParameters,Exceptions
-dontwarn **

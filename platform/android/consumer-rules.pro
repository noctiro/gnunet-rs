-keep class org.gnunet.sdk.NativeNode {
    native <methods>;
}
-keep class org.gnunet.sdk.NativeListener {
    <init>(int, int, int, long, long, byte[]);
}
-keep interface org.gnunet.sdk.NativeSocketProtection {
    boolean protect(int);
}

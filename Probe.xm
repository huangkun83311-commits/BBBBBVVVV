#import <Foundation/Foundation.h>
__attribute__((constructor)) static void probe_init(void){
    FILE *f=fopen("/var/mobile/Media/bs_mark.txt","a");
    if(f){fprintf(f,"probe loaded pn=%s\n",[[[NSProcessInfo processInfo] processName] UTF8String]);fclose(f);}
}

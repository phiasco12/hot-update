package com.company.hotupdate;

import android.app.Activity;
import android.app.Dialog;
import android.animation.ValueAnimator;
import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.ColorDrawable;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.view.accessibility.AccessibilityEvent;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.util.Locale;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/** Native UI only; no WebView content, dependencies, or update authority. */
final class NativeUpdateUI {
    private static final int BG=0xff111827, FG=0xfff8fafc, MUTED=0xffb9c5d6,
        ACCENT=0xff5eead4, TRACK=0xff344255, ERROR=0xfffda4af;
    private final Activity activity;
    private final Handler main=new Handler(Looper.getMainLooper());
    private volatile boolean disposed, paused;
    private volatile Decision pending;
    private Dialog dialog;
    private TextView heading, description, percentage;
    private Ring ring;
    private LinearLayout actions;
    private boolean showingProgress;
    private Runnable pendingRestart;
    private final Runnable performRestart=()->{
        if(!available())return;
        Runnable restart=pendingRestart;pendingRestart=null;dismiss();if(restart!=null)restart.run();
    };
    private static final class Decision {
        final CountDownLatch latch=new CountDownLatch(1);
        final AtomicBoolean done=new AtomicBoolean();
        volatile boolean accepted;
        void finish(boolean value){if(done.compareAndSet(false,true)){accepted=value;latch.countDown();}}
    }
    NativeUpdateUI(Activity activity){this.activity=activity;}
    private boolean available(){return !disposed&&!paused&&!activity.isFinishing()&&!activity.isDestroyed();}
    private int dp(float n){return Math.round(n*activity.getResources().getDisplayMetrics().density);}
    private GradientDrawable shape(int color,float radius){GradientDrawable d=new GradientDrawable();d.setColor(color);d.setCornerRadius(dp(radius));return d;}
    private TextView label(String text,int size,int color,boolean bold){TextView t=new TextView(activity);t.setText(text);t.setTextSize(size);t.setTextColor(color);t.setGravity(Gravity.CENTER);t.setIncludeFontPadding(true);if(bold)t.setTypeface(Typeface.DEFAULT,Typeface.BOLD);return t;}
    private void margin(LinearLayout parent,View child,int height,int top){LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,height<0?height:dp(height));p.topMargin=dp(top);parent.addView(child,p);}
    private Button button(String title,boolean primary){Button b=new Button(activity);b.setAllCaps(false);b.setText(title);b.setTextSize(15);b.setTypeface(Typeface.DEFAULT,Typeface.BOLD);b.setTextColor(primary?0xff062e2a:FG);b.setBackgroundTintList(ColorStateList.valueOf(primary?ACCENT:TRACK));b.setMinHeight(dp(48));return b;}
    private void dismiss(){if(ring!=null)ring.stop();if(dialog!=null){dialog.setOnCancelListener(null);dialog.dismiss();}dialog=null;ring=null;heading=null;description=null;percentage=null;actions=null;showingProgress=false;}
    private void screen(String title,String subtitle){
        dismiss();
        dialog=new Dialog(activity);dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        LinearLayout panel=new LinearLayout(activity);panel.setOrientation(LinearLayout.VERTICAL);panel.setGravity(Gravity.CENTER_HORIZONTAL);panel.setPadding(dp(24),dp(22),dp(24),dp(24));panel.setBackground(shape(BG,26));
        TextView eyebrow=label("APP UPDATE",11,ACCENT,true);eyebrow.setLetterSpacing(0.15f);margin(panel,eyebrow,-2,0);
        ring=new Ring(activity);LinearLayout.LayoutParams rp=new LinearLayout.LayoutParams(dp(126),dp(126));rp.topMargin=dp(18);rp.gravity=Gravity.CENTER_HORIZONTAL;panel.addView(ring,rp);
        percentage=label("",28,FG,true);margin(panel,percentage,-2,5);percentage.setVisibility(View.GONE);
        heading=label(title,23,FG,true);margin(panel,heading,-2,12);
        description=label(subtitle,14,MUTED,false);description.setLineSpacing(dp(3),1f);margin(panel,description,-2,8);
        actions=new LinearLayout(activity);actions.setOrientation(LinearLayout.VERTICAL);margin(panel,actions,-2,16);
        // Scroll container keeps confirmation controls reachable on small screens / large fonts.
        android.widget.ScrollView scroll=new android.widget.ScrollView(activity);scroll.setFillViewport(false);scroll.addView(panel);dialog.setContentView(scroll);
        dialog.setCanceledOnTouchOutside(false);dialog.show();
        Window w=dialog.getWindow();if(w!=null){w.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));w.addFlags(WindowManager.LayoutParams.FLAG_DIM_BEHIND);w.setDimAmount(.72f);int width=Math.min(dp(400),Math.max(dp(240),activity.getResources().getDisplayMetrics().widthPixels-dp(32)));w.setLayout(width,-2);}
    }
    private static String size(long bytes){if(bytes<1024)return bytes+" B";if(bytes<1048576)return String.format(Locale.getDefault(),"%.1f KB",bytes/1024d);return String.format(Locale.getDefault(),"%.1f MB",bytes/1048576d);}
    /** Blocks only the update worker. No network work starts before an explicit yes. */
    boolean confirm(long downloadBytes,boolean repair) throws InterruptedException {
        Decision d=new Decision();pending=d;
        main.post(()->{
            if(!available()||d.done.get()){d.finish(false);return;}
            try{
                screen(repair?"Repair update?":"Update available",(downloadBytes>0?size(downloadBytes)+" to download. ":"No additional files to download. ")+"After installation, you will need to close and reopen the app.");
                ring.mode=0;ring.invalidate();dialog.setCancelable(true);dialog.setOnCancelListener(x->{d.finish(false);dismiss();});
                Button yes=button("Update now",true), later=button("Later",false);margin(actions,yes,-2,0);margin(actions,later,-2,5);
                yes.setOnClickListener(v->{if(d.done.get()||!available()){d.finish(false);dismiss();return;}try{begin(downloadBytes);d.finish(true);if(!d.accepted)dismiss();}catch(RuntimeException e){dismiss();d.finish(false);}});
                later.setOnClickListener(v->{d.finish(false);dismiss();});
            }catch(RuntimeException e){dismiss();d.finish(false);}
        });
        try{if(!d.latch.await(5,TimeUnit.MINUTES))d.finish(false);return d.accepted;}
        finally{d.finish(false);pending=null;if(!d.accepted)main.post(this::dismiss);}
    }
    private void begin(long total){
        screen("Preparing your update","Please keep the app open while we verify and install your files.");
        showingProgress=true;dialog.setCancelable(false);percentage.setVisibility(View.VISIBLE);percentage.setText(total==0?"100%":"0%");ring.mode=1;ring.fraction=total==0?1:0;ring.invalidate();
    }
    void progress(long done,long total,String phase){
        main.post(()->{if(disposed||!showingProgress||dialog==null||ring==null)return;
            int pct=total==0?100:(int)Math.max(0,Math.min(100,done*100/total));
            ring.fraction=pct/100f;ring.invalidate();percentage.setText(pct+"%");
            heading.setText("downloading".equals(phase)?"Downloading update":"Verifying update");
            description.setText(size(Math.min(done,total))+" of "+size(total)+" downloaded"+(pct==100?"\nChecking files and saving release…":""));
        });
    }
    void failure(){main.post(()->{if(disposed||!showingProgress||dialog==null)return;dismiss();if(!available())return;try{screen("Update could not finish","No new release was activated. Please try again when you are ready.");ring.mode=3;ring.invalidate();dialog.setCancelable(true);Button close=button("Continue",true);margin(actions,close,-2,0);close.setOnClickListener(v->dismiss());}catch(RuntimeException e){dismiss();}});}
    /** At this point the manifest is committed; show the manual restart instructions. */
    void success(Runnable restart){main.post(()->{if(disposed)return;pendingRestart=restart;showSuccess();});}
    private void showSuccess(){
        main.removeCallbacks(performRestart);
        if(pendingRestart==null)return;
        if(!available()){dismiss();return;}
        try{
            screen("Update ready","Update installed successfully. To see the changes, completely close the app from your recent apps screen (swipe it away), then reopen it.");dialog.setCancelable(false);ring.animateSuccess();
            heading.sendAccessibilityEvent(AccessibilityEvent.TYPE_VIEW_FOCUSED);
            Button close=button("OK",true);margin(actions,close,-2,0);
            close.setOnClickListener(v->performRestart.run());
        }catch(RuntimeException e){dismiss();pendingRestart=null;}
    }
    void pause(){paused=true;Decision d=pending;if(d!=null)d.finish(false);main.post(()->{main.removeCallbacks(performRestart);if(!showingProgress)dismiss();});}
    void resume(){paused=false;main.post(()->{if(pendingRestart!=null)showSuccess();});}
    void destroy(){disposed=true;Decision d=pending;if(d!=null)d.finish(false);main.removeCallbacksAndMessages(null);main.post(()->{pendingRestart=null;dismiss();});}
    private final class Ring extends View {
        final Paint paint=new Paint(Paint.ANTI_ALIAS_FLAG);int mode;float fraction,check;ValueAnimator animator;
        Ring(Context c){super(c);setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);}
        void stop(){if(animator!=null){animator.cancel();animator=null;}}
        void animateSuccess(){mode=2;fraction=1;check=0;animator=ValueAnimator.ofFloat(0,1);animator.setDuration(950);animator.setInterpolator(new android.view.animation.DecelerateInterpolator());animator.addUpdateListener(a->{check=(float)a.getAnimatedValue();invalidate();});animator.start();}
        @Override protected void onDraw(Canvas c){super.onDraw(c);float x=getWidth()/2f,y=getHeight()/2f,r=Math.min(x,y)-dp(10);if(r<=0)return;paint.setStyle(Paint.Style.FILL);paint.setColor(0xff1c2b3a);c.drawCircle(x,y,r,paint);paint.setStyle(Paint.Style.STROKE);paint.setStrokeWidth(dp(6));paint.setStrokeCap(Paint.Cap.ROUND);paint.setColor(TRACK);c.drawCircle(x,y,r,paint);paint.setColor(mode==3?ERROR:ACCENT);RectF bounds=new RectF(x-r,y-r,x+r,y+r);
            if(mode==1){c.drawArc(bounds,-90,360*fraction,false,paint);return;}
            if(mode==2){
                // A drawn checkmark and a short, fading halo/particle burst.
                paint.setStrokeWidth(dp(6));c.drawCircle(x,y,r,paint);
                Path p=new Path();p.moveTo(x-r*.43f,y);p.lineTo(x-r*.12f,y+r*.30f);p.lineTo(x+r*.48f,y-r*.34f);
                android.graphics.PathMeasure m=new android.graphics.PathMeasure(p,false);Path segment=new Path();
                m.getSegment(0,m.getLength()*Math.min(1,check*1.5f),segment,true);c.drawPath(segment,paint);
                float burst=Math.max(0,(check-.30f)/.70f);
                if(burst>0&&burst<1){paint.setStyle(Paint.Style.FILL);paint.setAlpha((int)(180*(1-burst)));for(int i=0;i<8;i++){double angle=i*Math.PI/4;float distance=r*(.72f+.37f*burst);c.drawCircle(x+(float)Math.cos(angle)*distance,y+(float)Math.sin(angle)*distance,dp(2.5f),paint);}paint.setAlpha(255);}
                return;
            }
            if(mode==3){c.drawLine(x,y-r*.42f,x,y+r*.10f,paint);c.drawPoint(x,y+r*.40f,paint);return;}
            c.drawArc(bounds,-90,300,false,paint);c.drawLine(x,y-r*.45f,x,y+r*.30f,paint);c.drawLine(x-r*.30f,y,x,y+r*.30f,paint);c.drawLine(x+r*.30f,y,x,y+r*.30f,paint);c.drawLine(x-r*.42f,y+r*.52f,x+r*.42f,y+r*.52f,paint);
        }
    }
}

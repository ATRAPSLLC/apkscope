namespace Org.Dexscope.Store;

[Activity(Label = "Store", MainLauncher = true)]
public class MainActivity : Activity
{
    protected override void OnCreate(Bundle? savedInstanceState)
    {
        base.OnCreate(savedInstanceState);
        Title = Greeting.Text;
    }
}

public static class Greeting
{
    public const string Text = "assembly store";
}
